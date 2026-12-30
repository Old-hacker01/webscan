#!/usr/bin/env python3
"""
WEBSCAN - Advanced Website Security Scanner
Version 4.0.0

Modern web reconnaissance and security assessment toolkit for authorized
penetration testing and security reviews. Covers:

  - DNS, WHOIS, TLS certificate and HTTP security header analysis
  - Passive and active technology stack fingerprinting
  - Sensitive file, backup, Spring Boot Actuator and API docs exposure checks
  - Admin/login panel discovery with soft-404 baseline comparison
  - JavaScript reconnaissance (hardcoded secrets, endpoints, source maps)
  - Subdomain enumeration (Certificate Transparency, passive DNS, brute force)
  - Potential subdomain takeover detection
  - Port scanning (nmap via XML output, pure-Python socket fallback)
  - GraphQL introspection and WordPress enumeration checks
  - Risk scoring and JSON / Markdown report generation

Use only against systems you own or have explicit written authorization to test.
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import ipaddress
import json
import math
import os
import random
import re
import shutil
import socket
import sqlite3
import ssl
import string
import subprocess
import sys
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlencode, urljoin, urlparse

try:
    import readline  # noqa: F401  (optional line editing in interactive mode)
except Exception:
    pass

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
import urllib3
from bs4 import BeautifulSoup
from colorama import init as colorama_init, Fore, Style
import dns.resolver
import tldextract

try:
    import whois
except Exception:  # pragma: no cover - optional dependency
    whois = None

try:
    import jsbeautifier
except Exception:  # pragma: no cover - optional dependency
    jsbeautifier = None

try:
    _TLD = tldextract.TLDExtract(suffix_list_urls=())
except Exception:  # pragma: no cover
    _TLD = None

# Suppress noisy SSL warnings for authorized scanning of self-signed/lab targets
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

VERSION = "4.0.0"
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0 Safari/537.36 WebScan/4.0"
)
DEFAULT_PORTS = (
    "21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1433,1521,2049,"
    "2375,2376,3000,3306,3389,5000,5432,5672,5900,6379,6443,8000,8008,8080,"
    "8081,8443,8888,9000,9090,9200,9300,10250,11211,15672,27017"
)
SECURITY_HEADERS = (
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Resource-Policy",
)
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
SEVERITY_COLORS = {
    "CRITICAL": Fore.RED + Style.BRIGHT,
    "HIGH": Fore.RED,
    "MEDIUM": Fore.YELLOW,
    "LOW": Fore.CYAN,
    "INFO": Fore.WHITE,
}
RISK_WEIGHTS = {"CRITICAL": 65, "HIGH": 28, "MEDIUM": 5, "LOW": 1, "INFO": 0}
AWAY = Fore.RESET

DB_PATH = os.environ.get("WEBSCAN_DB") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "webscan.db"
)


class Config:
    timeout = 10.0
    threads = 15
    passive = False
    skip_ports = False
    skip_subdomains = False
    skip_wayback = False
    skip_js = False
    ports = DEFAULT_PORTS
    color = True


CFG = Config()
_db_lock = threading.Lock()
_local = threading.local()


# ============================================================
# OUTPUT HELPERS
# ============================================================

def print_section(title):
    print(Fore.CYAN + "\n" + "=" * 60)
    print(Fore.CYAN + f" {title}")
    print(Fore.CYAN + "=" * 60)


def info(msg):
    print(Fore.CYAN + msg)


def good(msg):
    print(Fore.GREEN + msg)


def warn(msg):
    print(Fore.YELLOW + msg)


def bad(msg):
    print(Fore.RED + msg)


def banner():
    print(Fore.CYAN + r"""
     __      __   _______   _______   _______   _______   __   __
    |  |    |  | |       | |       | |       | |       | |  | |  |
    |  |    |  | |  _____| |  _____| |    ___| |    ___| |  |_|  |
    |  |    |  | | |_____  | |_____  |   |___  |   |___  |       |
    |  |    |  | |_____  | |_____  | |    ___| |    ___| |       |
    |  |___ |  |  _____| |  _____| | |   |___  |   |___  |   _   |
    |_______||__| |_______| |_______| |_______| |_______| |__| |__|
    """)
    print(Fore.YELLOW + " " * 15 + f"WEBSCAN v{VERSION} - Advanced Website Scanner")
    print(Fore.YELLOW + " " * 20 + "Developed By iamfazo")
    print(Fore.RED + " " * 12 + "[!] For authorized security testing only. You must have permission.")


# ============================================================
# HTTP SESSION / REQUEST HELPERS
# ============================================================

def get_session():
    """Thread-local requests session with retries and pooled connections."""
    session = getattr(_local, "session", None)
    if session is None:
        session = requests.Session()
        session.headers.update({
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Connection": "keep-alive",
        })
        retry = Retry(
            total=2,
            connect=2,
            read=2,
            backoff_factor=0.3,
            status_forcelist=(429, 500, 502, 503, 504),
            allowed_methods=frozenset(["GET", "HEAD", "OPTIONS"]),
            raise_on_status=False,
        )
        adapter = HTTPAdapter(max_retries=retry, pool_connections=20, pool_maxsize=20)
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        _local.session = session
    return session


def http_request(url, method="GET", timeout=None, allow_redirects=True, headers=None,
                 max_bytes=2_000_000, data=None, params=None):
    """Perform an HTTP request with bounded response size. Returns Response or None."""
    session = get_session()
    kwargs = {
        "timeout": timeout or CFG.timeout,
        "verify": False,
        "allow_redirects": allow_redirects,
        "stream": True,
    }
    if headers:
        kwargs["headers"] = headers
    if data is not None:
        kwargs["data"] = data
    if params is not None:
        kwargs["params"] = params
    try:
        r = session.request(method, url, **kwargs)
    except requests.RequestException:
        return None
    try:
        set_cookie_headers = []
        try:
            set_cookie_headers = list(r.raw.headers.getlist("Set-Cookie"))
        except Exception:
            pass
        if method.upper() == "HEAD":
            body = b""
        else:
            try:
                body = r.raw.read(max_bytes + 1, decode_content=True) or b""
            except Exception:
                body = b""
        r._content = body[:max_bytes]
        r._content_consumed = True
        r._set_cookie_headers = set_cookie_headers
    finally:
        r.close()
    return r


def body_text(resp):
    """Decode response body using a safe encoding (UTF-8 default for text)."""
    if resp is None:
        return ""
    raw = resp.content or b""
    ctype = (resp.headers.get("Content-Type", "") or "").lower()
    encoding = resp.encoding if "charset=" in ctype else "utf-8"
    try:
        return raw.decode(encoding or "utf-8", errors="replace")
    except LookupError:
        return raw.decode("utf-8", errors="replace")


def extract_title(html):
    m = re.search(r"<title[^>]*>(.*?)</title>", html or "", re.I | re.S)
    if not m:
        return ""
    title = re.sub(r"<[^>]+>", "", m.group(1))
    return re.sub(r"\s+", " ", title).strip()[:150]


def shannon_entropy(value):
    if not value:
        return 0.0
    counts = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


# ============================================================
# URL / DNS UTILS
# ============================================================

def normalize_url(url):
    url = (url or "").strip().strip("\"'")
    if not url:
        return ""
    if not re.match(r"^https?://", url, re.I):
        url = "https://" + url
    return url


def is_valid_url(url):
    try:
        p = urlparse(url)
        if p.scheme not in ("http", "https") or not p.hostname:
            return False
        _ = p.port  # raises ValueError on malformed port
        return True
    except ValueError:
        return False


def origin_of(url):
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}"


def join_origin(origin, path):
    return origin.rstrip("/") + "/" + path.lstrip("/")


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def registrable_domain(host):
    if not host or is_ip(host):
        return None
    try:
        ext = _TLD(host) if _TLD is not None else tldextract.extract(host)
        if ext.domain and ext.suffix:
            return f"{ext.domain}.{ext.suffix}".lower()
    except Exception:
        pass
    return None


def resolve_ips(host, timeout=4.0):
    """Resolve all A/AAAA records via the system resolver."""
    result = {}

    def worker():
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            result["ips"] = sorted({info[4][0] for info in infos})
        except Exception:
            result["ips"] = []

    t = threading.Thread(target=worker, daemon=True)
    t.start()
    t.join(timeout)
    return result.get("ips", [])


def get_primary_ip(host):
    ips = resolve_ips(host)
    ipv4 = [ip for ip in ips if ":" not in ip]
    return ipv4[0] if ipv4 else (ips[0] if ips else None)


def _dns_resolve(name, rtype, timeout=5.0):
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout
    return resolver.resolve(name, rtype)


def _txt_value(rdata):
    strings = getattr(rdata, "strings", None)
    if strings is not None:
        return b"".join(strings).decode("utf-8", "replace")
    return str(rdata).strip('"')


# ============================================================
# DATABASE
# ============================================================

def db_connect():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.execute("PRAGMA busy_timeout=30000")
    return conn


def init_db():
    conn = db_connect()
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        c = conn.cursor()
        c.execute("""CREATE TABLE IF NOT EXISTS scans
                     (id INTEGER PRIMARY KEY AUTOINCREMENT,
                      url TEXT,
                      ip TEXT,
                      cms TEXT,
                      database TEXT,
                      estimated_users INTEGER,
                      scan_date TEXT,
                      ports TEXT,
                      vulnerabilities TEXT,
                      risk_score INTEGER)""")
        c.execute("""CREATE TABLE IF NOT EXISTS js_findings
                     (id INTEGER PRIMARY KEY AUTOINCREMENT,
                      scan_id INTEGER,
                      js_url TEXT,
                      finding_type TEXT,
                      finding_value TEXT,
                      severity TEXT)""")
        c.execute("""CREATE TABLE IF NOT EXISTS subdomains
                     (id INTEGER PRIMARY KEY AUTOINCREMENT,
                      scan_id INTEGER,
                      subdomain TEXT,
                      ip TEXT,
                      status TEXT)""")
        c.execute("""CREATE TABLE IF NOT EXISTS technologies
                     (id INTEGER PRIMARY KEY AUTOINCREMENT,
                      scan_id INTEGER,
                      category TEXT,
                      tech_name TEXT)""")
        c.execute("""CREATE TABLE IF NOT EXISTS findings
                     (id INTEGER PRIMARY KEY AUTOINCREMENT,
                      scan_id INTEGER,
                      category TEXT,
                      title TEXT,
                      severity TEXT,
                      confidence TEXT,
                      url TEXT,
                      evidence TEXT,
                      remediation TEXT,
                      cwe TEXT)""")
        c.execute("""CREATE TABLE IF NOT EXISTS scan_meta
                     (scan_id INTEGER,
                      key TEXT,
                      value TEXT,
                      UNIQUE(scan_id, key))""")
        c.execute("CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_js_scan ON js_findings(scan_id)")
        conn.commit()
    finally:
        conn.close()


def _db_execute(sql, params=()):
    with _db_lock:
        conn = db_connect()
        try:
            cur = conn.execute(sql, params)
            conn.commit()
            return cur.lastrowid
        finally:
            conn.close()


def save_scan(url, ip, cms, database, estimated_users, ports, vulnerabilities, risk_score=0):
    return _db_execute(
        "INSERT INTO scans (url, ip, cms, database, estimated_users, scan_date, ports, vulnerabilities, risk_score) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (url, ip, cms, database, estimated_users,
         datetime.now().strftime("%Y-%m-%d %H:%M:%S"), ports, vulnerabilities, risk_score),
    )


def update_scan(scan_id, ip, cms, database, estimated_users, ports, vulnerabilities, risk_score):
    _db_execute(
        "UPDATE scans SET ip=?, cms=?, database=?, estimated_users=?, ports=?, vulnerabilities=?, risk_score=? WHERE id=?",
        (ip, cms, database, estimated_users, ports, vulnerabilities, risk_score, scan_id),
    )


def save_js_finding(scan_id, js_url, finding_type, finding_value, severity):
    _db_execute(
        "INSERT INTO js_findings (scan_id, js_url, finding_type, finding_value, severity) VALUES (?, ?, ?, ?, ?)",
        (scan_id, js_url, finding_type, finding_value, severity),
    )


def save_subdomain(scan_id, subdomain, ip, status):
    _db_execute(
        "INSERT INTO subdomains (scan_id, subdomain, ip, status) VALUES (?, ?, ?, ?)",
        (scan_id, subdomain, ip, status),
    )


def save_technology(scan_id, category, tech_name):
    _db_execute(
        "INSERT INTO technologies (scan_id, category, tech_name) VALUES (?, ?, ?)",
        (scan_id, category, tech_name),
    )


def save_finding(scan_id, f):
    _db_execute(
        "INSERT INTO findings (scan_id, category, title, severity, confidence, url, evidence, remediation, cwe) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (scan_id, f.category, f.title, f.severity, f.confidence, f.url,
         f.evidence[:4000], f.remediation[:2000], f.cwe),
    )


def save_meta(scan_id, key, value):
    _db_execute(
        "INSERT OR REPLACE INTO scan_meta (scan_id, key, value) VALUES (?, ?, ?)",
        (scan_id, key, json.dumps(value, default=str, ensure_ascii=False)),
    )


# ============================================================
# FINDINGS / RISK MODEL
# ============================================================

@dataclass
class Finding:
    category: str
    title: str
    severity: str
    url: str = ""
    evidence: str = ""
    remediation: str = ""
    cwe: str = ""
    confidence: str = "High"

    def to_dict(self):
        return {
            "category": self.category,
            "title": self.title,
            "severity": self.severity,
            "confidence": self.confidence,
            "url": self.url,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "cwe": self.cwe,
        }


def record_finding(findings, finding, notify=True):
    """Deduplicate and append a finding, optionally printing it."""
    for existing in findings:
        if (existing.category == finding.category and
                existing.title == finding.title and existing.url == finding.url):
            return False
    if notify:
        color = SEVERITY_COLORS.get(finding.severity, Fore.WHITE)
        suffix = f" -> {finding.url}" if finding.url else ""
        print(color + f"    [{finding.severity}] {finding.title}{suffix}")
    findings.append(finding)
    return True


def compute_risk(findings):
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    score = 0
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        score += RISK_WEIGHTS.get(f.severity, 0)
    score = min(100, score)
    if score >= 60:
        level = "CRITICAL"
    elif score >= 28:
        level = "HIGH"
    elif score >= 5:
        level = "MEDIUM"
    else:
        level = "LOW"
    return {"score": score, "level": level, "counts": counts}


def risk_level_for_score(score):
    if score >= 60:
        return "CRITICAL"
    if score >= 28:
        return "HIGH"
    if score >= 5:
        return "MEDIUM"
    return "LOW"


def persist_findings(scan_id, findings):
    for f in sorted(findings, key=lambda x: SEVERITY_ORDER.get(x.severity, 9)):
        save_finding(scan_id, f)


def vulnerability_summary(findings):
    significant = [f for f in findings if f.severity in ("CRITICAL", "HIGH", "MEDIUM")]
    if not significant:
        return "No significant vulnerabilities found"
    significant.sort(key=lambda x: SEVERITY_ORDER.get(x.severity, 9))
    return "; ".join(f"[{f.severity}] {f.title}" for f in significant[:15])


# ============================================================
# DNS / WHOIS
# ============================================================

def get_dns_records(domain, findings):
    records = {}
    query_types = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA")
    for rtype in query_types:
        try:
            answers = _dns_resolve(domain, rtype, timeout=5)
            if rtype in ("A", "AAAA"):
                records[rtype] = sorted({str(r) for r in answers})
            elif rtype in ("CNAME", "NS"):
                records[rtype] = sorted({str(r.target).rstrip(".") for r in answers})
            elif rtype == "MX":
                mx_values = set()
                for r in answers:
                    exchange = getattr(r, "exchange", None)
                    exchange_str = str(exchange).rstrip(".") if exchange is not None else ""
                    if exchange_str and exchange_str != ".":
                        mx_values.add(f"{r.preference} {exchange_str}")
                    else:
                        mx_values.add(f"{r.preference} (null MX - domain does not accept mail)")
                records[rtype] = sorted(mx_values)
            elif rtype == "TXT":
                records[rtype] = [_txt_value(r) for r in answers]
            elif rtype == "CAA":
                records[rtype] = sorted({str(r) for r in answers})
            else:
                records[rtype] = [str(r) for r in answers][:1]
        except Exception:
            continue

    # SPF
    txts = records.get("TXT", [])
    spf = [t for t in txts if "v=spf1" in t.lower()]
    if not spf:
        record_finding(findings, Finding(
            "dns", "SPF record not published", "LOW", url=f"dns:{domain}",
            evidence="No TXT record containing v=spf1 was found.",
            remediation="Publish an SPF record restricting which hosts may send email for the domain.",
            cwe="CWE-16", confidence="Medium"))
    else:
        spf_l = spf[0].lower()
        if "+all" in spf_l:
            record_finding(findings, Finding(
                "dns", "SPF record uses permissive +all mechanism", "MEDIUM", url=f"dns:{domain}",
                evidence=spf[0][:200],
                remediation="Replace +all with -all (or ~all) and list only authorized sending hosts.",
                cwe="CWE-16"))
        elif "?all" in spf_l:
            record_finding(findings, Finding(
                "dns", "SPF record uses neutral ?all mechanism", "LOW", url=f"dns:{domain}",
                evidence=spf[0][:200],
                remediation="Use -all or ~all instead of ?all to prevent unauthorized senders from passing SPF.",
                cwe="CWE-16"))

    # DMARC
    dmarc_values = []
    try:
        for r in _dns_resolve(f"_dmarc.{domain}", "TXT", timeout=5):
            dmarc_values.append(_txt_value(r))
    except Exception:
        pass
    if dmarc_values:
        records["DMARC"] = dmarc_values
        dmarc_l = " ".join(dmarc_values).lower()
        if "p=none" in dmarc_l:
            record_finding(findings, Finding(
                "dns", "DMARC policy is set to none (monitor only)", "LOW", url=f"dns:{domain}",
                evidence=dmarc_values[0][:200],
                remediation="Move the DMARC policy to quarantine or reject once mail flows are validated.",
                cwe="CWE-16"))
    else:
        record_finding(findings, Finding(
            "dns", "DMARC record not published", "LOW", url=f"dns:{domain}",
            evidence="No TXT record found at _dmarc." + domain,
            remediation="Publish a DMARC record (start with p=none and reporting, then move to quarantine/reject).",
            cwe="CWE-16", confidence="Medium"))

    if not records.get("CAA"):
        record_finding(findings, Finding(
            "dns", "CAA record not published", "INFO", url=f"dns:{domain}",
            evidence="No CAA record restricts which CAs may issue certificates for the domain.",
            remediation="Publish a CAA record listing your authorized certificate authorities.",
            cwe="CWE-16", confidence="Medium"))
    return records


def get_whois_summary(domain, timeout=8.0):
    """WHOIS lookup in a daemon thread so slow registry responses never block."""
    if whois is None or not domain:
        return None
    holder = {}

    def worker():
        try:
            holder["data"] = whois.whois(domain)
        except Exception as exc:
            holder["error"] = str(exc)

    t = threading.Thread(target=worker, daemon=True)
    t.start()
    t.join(timeout)
    w = holder.get("data")
    if not w:
        return None

    def field(key, keep_list=False):
        try:
            val = w.get(key) if hasattr(w, "get") else getattr(w, key, None)
        except Exception:
            val = None
        if isinstance(val, list):
            if keep_list:
                return val
            return val[0] if val else None
        return val

    out = {}
    for key in ("registrar", "org", "country", "creation_date", "expiration_date", "name_servers"):
        val = field(key, keep_list=(key == "name_servers"))
        if val:
            if key == "name_servers" and isinstance(val, list):
                val = ", ".join(str(v) for v in val[:6])
            out[key] = str(val)
    return out or None


# ============================================================
# TLS INSPECTION
# ============================================================

def _cert_name_to_str(name):
    parts = []
    for rdn in name or ():
        for k, v in rdn:
            parts.append(f"{k}={v}")
    return ", ".join(parts)


def _decode_der_cert(der_bytes):
    try:
        pem = ssl.DER_cert_to_PEM_cert(der_bytes)
        fd, path = tempfile.mkstemp(suffix=".pem")
        try:
            with os.fdopen(fd, "w") as fh:
                fh.write(pem)
            return ssl._ssl._test_decode_cert(path)
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass
    except Exception:
        return {}


def cert_matches_host(cert, host):
    if not cert:
        return True
    names = []
    for typ, val in cert.get("subjectAltName", ()):
        if typ.lower() == "dns":
            names.append(val.lower())
    if not names:
        for rdn in cert.get("subject", ()):
            for k, v in rdn:
                if k.lower() == "commonname":
                    names.append(v.lower())
    host_l = host.lower().rstrip(".")
    for name in names:
        if name == host_l:
            return True
        if name.startswith("*.") and host_l.endswith(name[1:]) and host_l.count(".") == name.count("."):
            return True
    return False


def get_tls_info(host, port=443):
    info = {"host": host, "port": port}
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=CFG.timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as ssock:
                info["version"] = ssock.version()
                cipher = ssock.cipher()
                info["cipher"] = cipher[0] if cipher else ""
                der = ssock.getpeercert(binary_form=True)
        if der:
            cert = _decode_der_cert(der)
            if cert:
                info["subject"] = _cert_name_to_str(cert.get("subject"))
                info["issuer"] = _cert_name_to_str(cert.get("issuer"))
                info["not_before"] = cert.get("notBefore", "")
                info["not_after"] = cert.get("notAfter", "")
                info["san"] = [val for typ, val in cert.get("subjectAltName", ()) if typ.lower() == "dns"][:20]
                info["hostname_ok"] = cert_matches_host(cert, host)
                try:
                    ts = ssl.cert_time_to_seconds(cert["notAfter"])
                    not_after = datetime.fromtimestamp(ts, timezone.utc)
                    info["days_left"] = int((not_after - datetime.now(timezone.utc)).total_seconds() // 86400)
                except Exception:
                    pass
    except Exception as exc:
        info["error"] = str(exc)
        return info

    try:
        vctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=CFG.timeout) as raw:
            with vctx.wrap_socket(raw, server_hostname=host) as ssock:
                _ = ssock.version()
        info["verify_ok"] = True
    except ssl.SSLCertVerificationError as exc:
        info["verify_ok"] = False
        info["verify_error"] = getattr(exc, "verify_message", None) or str(exc)
    except Exception as exc:
        info["verify_ok"] = None
        info["verify_error"] = str(exc)
    return info


def analyze_tls(host, port, findings, scheme="https"):
    info = get_tls_info(host, port)
    if info.get("error"):
        if scheme == "https":
            warn(f"[!] TLS inspection failed: {info['error']}")
        return info

    if info.get("version") in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1"):
        record_finding(findings, Finding(
            "tls", f"Obsolete TLS protocol negotiated: {info['version']}", "HIGH", url=f"https://{host}:{port}",
            evidence=f"Negotiated {info.get('version')} with cipher {info.get('cipher', '')}",
            remediation="Disable TLS 1.0/1.1 and SSLv3; require TLS 1.2 or TLS 1.3 with modern cipher suites.",
            cwe="CWE-326"))

    days_left = info.get("days_left")
    if days_left is not None:
        if days_left < 0:
            record_finding(findings, Finding(
                "tls", "TLS certificate has expired", "CRITICAL", url=f"https://{host}:{port}",
                evidence=f"Certificate expired {abs(days_left)} day(s) ago (notAfter: {info.get('not_after')}, issuer: {info.get('issuer')})",
                remediation="Renew and deploy a valid certificate immediately and automate renewal.",
                cwe="CWE-295"))
        elif days_left <= 14:
            record_finding(findings, Finding(
                "tls", "TLS certificate expires within 14 days", "HIGH", url=f"https://{host}:{port}",
                evidence=f"Certificate expires in {days_left} day(s) (notAfter: {info.get('not_after')})",
                remediation="Renew the certificate and verify automated renewal is working.",
                cwe="CWE-295"))
        elif days_left <= 30:
            record_finding(findings, Finding(
                "tls", "TLS certificate expires within 30 days", "MEDIUM", url=f"https://{host}:{port}",
                evidence=f"Certificate expires in {days_left} day(s) (notAfter: {info.get('not_after')})",
                remediation="Renew the certificate and verify automated renewal is working.",
                cwe="CWE-295"))

    hostname_ok = info.get("hostname_ok", True)
    if not hostname_ok:
        record_finding(findings, Finding(
            "tls", "TLS certificate does not match the target hostname", "HIGH", url=f"https://{host}:{port}",
            evidence=f"Certificate SANs: {', '.join(info.get('san', [])) or info.get('subject', 'unknown')}",
            remediation="Install a certificate whose Subject Alternative Name includes the target hostname.",
            cwe="CWE-295"))

    if info.get("verify_ok") is False:
        err = (info.get("verify_error") or "").lower()
        expired = days_left is not None and days_left < 0
        hostname_mismatch = not hostname_ok and ("hostname" in err or "match" in err)
        if not expired and not hostname_mismatch:
            if "self-signed" in err or "self signed" in err:
                record_finding(findings, Finding(
                    "tls", "TLS certificate is self-signed", "MEDIUM", url=f"https://{host}:{port}",
                    evidence=info.get("verify_error", ""),
                    remediation="Deploy a certificate signed by a trusted CA (for example Let's Encrypt or a corporate CA).",
                    cwe="CWE-295"))
            else:
                record_finding(findings, Finding(
                    "tls", "TLS certificate is not trusted by the system CA store", "MEDIUM", url=f"https://{host}:{port}",
                    evidence=info.get("verify_error", ""),
                    remediation="Serve the complete certificate chain from a trusted CA, including intermediates.",
                    cwe="CWE-295"))
    return info


# ============================================================
# HTTP SECURITY ANALYSIS
# ============================================================

REMEDIATION_HEADERS = (
    "Configure the recommended HTTP security headers at the application or reverse proxy: "
    "HSTS, Content-Security-Policy, X-Frame-Options/CSP frame-ancestors, "
    "X-Content-Type-Options, Referrer-Policy and Permissions-Policy."
)


def analyze_headers(url, resp, findings):
    h = resp.headers
    final_scheme = urlparse(resp.url or url).scheme
    if final_scheme == "https":
        hsts = h.get("Strict-Transport-Security")
        if not hsts:
            record_finding(findings, Finding(
                "headers", "Missing Strict-Transport-Security (HSTS) header", "MEDIUM", url=resp.url or url,
                evidence="Strict-Transport-Security header not present in HTTPS response.",
                remediation=REMEDIATION_HEADERS, cwe="CWE-319"))
        else:
            m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
            if not m or int(m.group(1)) < 15552000:
                record_finding(findings, Finding(
                    "headers", "HSTS max-age is too short", "LOW", url=resp.url or url,
                    evidence=f"Strict-Transport-Security: {hsts[:150]}",
                    remediation="Set Strict-Transport-Security with max-age of at least 15552000 (180 days), includeSubDomains, and preload where appropriate.",
                    cwe="CWE-319"))
            elif "includesubdomains" not in hsts.lower():
                record_finding(findings, Finding(
                    "headers", "HSTS does not include subdomains", "INFO", url=resp.url or url,
                    evidence=f"Strict-Transport-Security: {hsts[:150]}",
                    remediation="Add includeSubDomains to the HSTS header once all subdomains are served over HTTPS.",
                    cwe="CWE-319", confidence="Medium"))

    csp = h.get("Content-Security-Policy")
    if not csp:
        record_finding(findings, Finding(
            "headers", "Missing Content-Security-Policy (CSP) header", "MEDIUM", url=resp.url or url,
            evidence="Content-Security-Policy header not present.",
            remediation="Deploy a restrictive Content-Security-Policy and roll it out in report-only mode first.",
            cwe="CWE-1021", confidence="Medium"))
    else:
        csp_l = csp.lower()
        weak_bits = []
        if "'unsafe-inline'" in csp_l:
            weak_bits.append("'unsafe-inline'")
        if "'unsafe-eval'" in csp_l:
            weak_bits.append("'unsafe-eval'")
        if weak_bits:
            record_finding(findings, Finding(
                "headers", "Content-Security-Policy contains weak directives", "LOW", url=resp.url or url,
                evidence=f"{', '.join(weak_bits)} present in: {csp[:180]}",
                remediation="Remove unsafe-inline/unsafe-eval by using nonces or hashes and moving inline script to external files.",
                cwe="CWE-1021", confidence="Medium"))

    xfo = h.get("X-Frame-Options")
    csp_frame = bool(csp and "frame-ancestors" in csp.lower())
    if not xfo and not csp_frame:
        record_finding(findings, Finding(
            "headers", "Missing clickjacking protection", "MEDIUM", url=resp.url or url,
            evidence="Neither X-Frame-Options nor CSP frame-ancestors is set.",
            remediation="Set X-Frame-Options: DENY (or SAMEORIGIN) and/or CSP frame-ancestors 'none'.",
            cwe="CWE-1021", confidence="Medium"))

    xcto = h.get("X-Content-Type-Options", "")
    if xcto.strip().lower() != "nosniff":
        record_finding(findings, Finding(
            "headers", "Missing or invalid X-Content-Type-Options header", "LOW", url=resp.url or url,
            evidence=f"X-Content-Type-Options: {xcto or '(missing)'}",
            remediation="Set X-Content-Type-Options: nosniff on all responses.",
            cwe="CWE-16"))

    ref = h.get("Referrer-Policy", "")
    if not ref:
        record_finding(findings, Finding(
            "headers", "Missing Referrer-Policy header", "LOW", url=resp.url or url,
            evidence="Referrer-Policy header not present.",
            remediation="Set Referrer-Policy: strict-origin-when-cross-origin (or stricter).",
            cwe="CWE-200", confidence="Medium"))
    elif ref.strip().lower() in ("unsafe-url", "no-referrer-when-downgrade"):
        record_finding(findings, Finding(
            "headers", "Weak Referrer-Policy value", "LOW", url=resp.url or url,
            evidence=f"Referrer-Policy: {ref}",
            remediation="Use strict-origin-when-cross-origin, same-origin or no-referrer.",
            cwe="CWE-200", confidence="Medium"))

    if not h.get("Permissions-Policy"):
        record_finding(findings, Finding(
            "headers", "Missing Permissions-Policy header", "LOW", url=resp.url or url,
            evidence="Permissions-Policy header not present.",
            remediation="Set Permissions-Policy to disable browser features the site does not need (camera, microphone, geolocation, etc.).",
            cwe="CWE-16", confidence="Medium"))

    server = h.get("Server", "")
    if server and re.search(r"\d", server):
        record_finding(findings, Finding(
            "headers", "Server banner discloses version information", "LOW", url=resp.url or url,
            evidence=f"Server: {server}",
            remediation="Remove or genericize the Server header (e.g., server_tokens off in Nginx, ServerTokens Prod in Apache).",
            cwe="CWE-200"))

    x_powered = h.get("X-Powered-By", "")
    if x_powered:
        record_finding(findings, Finding(
            "headers", "X-Powered-By header discloses backend technology", "LOW", url=resp.url or url,
            evidence=f"X-Powered-By: {x_powered}",
            remediation="Remove the X-Powered-By header in application/framework or web server configuration.",
            cwe="CWE-200"))


def analyze_cookies(resp, findings):
    raw_cookies = list(getattr(resp, "_set_cookie_headers", []) or [])
    if not raw_cookies:
        sc = resp.headers.get("Set-Cookie")
        if sc:
            raw_cookies = [sc]
    seen = set()
    for raw in raw_cookies:
        name = raw.split(";", 1)[0].split("=", 1)[0].strip()
        if not name or (name, raw) in seen:
            continue
        seen.add((name, raw))
        lower = raw.lower()
        missing = []
        if "secure" not in lower:
            missing.append("Secure")
        if "httponly" not in lower:
            missing.append("HttpOnly")
        if "samesite" not in lower:
            missing.append("SameSite")
        if not missing:
            continue
        sensitive = bool(re.search(r"sess|auth|token|jwt|sid|login|remember", name, re.I))
        severity = "MEDIUM" if sensitive and "Secure" in missing else "LOW"
        record_finding(findings, Finding(
            "cookies", f"Cookie '{name}' missing security attributes: {', '.join(missing)}", severity,
            url=resp.url,
            evidence=raw[:200],
            remediation="Set Secure, HttpOnly (for session cookies) and SameSite=Lax or SameSite=Strict on sensitive cookies.",
            cwe="CWE-614"))


def check_cors(url, findings):
    test_origin = "https://webscan-cors-test.example"
    result = {"test_origin": test_origin, "acao": "", "acac": ""}
    r = http_request(url, headers={"Origin": test_origin, "Cache-Control": "no-cache"})
    if r is None:
        return result
    acao = r.headers.get("Access-Control-Allow-Origin", "")
    acac = r.headers.get("Access-Control-Allow-Credentials", "")
    result.update({"acao": acao, "acac": acac})
    flagged = False
    if acao == test_origin and acac.lower() == "true":
        flagged = True
        record_finding(findings, Finding(
            "cors", "CORS reflects arbitrary Origin with credentials allowed", "HIGH", url=url,
            evidence=f"Origin: {test_origin} -> Access-Control-Allow-Origin: {acao}; Access-Control-Allow-Credentials: {acac}",
            remediation="Use a strict allowlist of trusted origins; never reflect arbitrary Origin values when credentials are allowed.",
            cwe="CWE-942"))
    elif acao == test_origin:
        flagged = True
        record_finding(findings, Finding(
            "cors", "CORS reflects arbitrary Origin", "MEDIUM", url=url,
            evidence=f"Origin: {test_origin} -> Access-Control-Allow-Origin: {acao}",
            remediation="Use an allowlist of trusted origins instead of reflecting the request Origin header.",
            cwe="CWE-942", confidence="Medium"))
    elif acao == "*" and acac.lower() == "true":
        flagged = True
        record_finding(findings, Finding(
            "cors", "CORS allows wildcard origin together with credentials", "HIGH", url=url,
            evidence=f"Access-Control-Allow-Origin: *; Access-Control-Allow-Credentials: {acac}",
            remediation="Never combine a wildcard origin with credentials; use an explicit origin allowlist.",
            cwe="CWE-942"))
    elif acao == "*":
        record_finding(findings, Finding(
            "cors", "CORS allows wildcard origin", "INFO", url=url,
            evidence=f"Access-Control-Allow-Origin: *",
            remediation="Confirm that public wildcard access is intentional and that no sensitive or authenticated data is exposed.",
            cwe="CWE-942", confidence="Medium"))
    if not flagged:
        r2 = http_request(url, headers={"Origin": "null", "Cache-Control": "no-cache"})
        if r2 is not None:
            acao2 = r2.headers.get("Access-Control-Allow-Origin", "")
            acac2 = r2.headers.get("Access-Control-Allow-Credentials", "")
            result["null_origin"] = {"acao": acao2, "acac": acac2}
            if acao2 == "null" and acac2.lower() == "true":
                record_finding(findings, Finding(
                    "cors", "CORS trusts the 'null' origin with credentials", "HIGH", url=url,
                    evidence=f"Origin: null -> Access-Control-Allow-Origin: null; Access-Control-Allow-Credentials: {acac2}",
                    remediation="Reject the null Origin and use an explicit allowlist of trusted origins.",
                    cwe="CWE-942"))
    return result


def check_http_methods(origin, findings):
    r = http_request(join_origin(origin, "/"), method="OPTIONS")
    result = {}
    if r is None:
        return result
    allow = r.headers.get("Allow", "") or r.headers.get("Access-Control-Allow-Methods", "")
    result = {"status": r.status_code, "allow": allow}
    methods = {m.strip().upper() for m in allow.split(",") if m.strip()}
    if "TRACE" in methods:
        record_finding(findings, Finding(
            "http", "HTTP TRACE method advertised as allowed", "MEDIUM", url=origin,
            evidence=f"Allow: {allow}",
            remediation="Disable TRACE in the web server configuration (TraceEnable off in Apache, or reject it at the proxy).",
            cwe="CWE-693"))
    dangerous = sorted(methods & {"PUT", "DELETE", "PROPFIND", "MKCOL", "COPY", "MOVE"})
    if dangerous:
        record_finding(findings, Finding(
            "http", f"Dangerous HTTP methods advertised: {', '.join(dangerous)}", "LOW", url=origin,
            evidence=f"Allow: {allow}",
            remediation="Restrict HTTP methods to those required by the application and disable WebDAV if unused.",
            cwe="CWE-650", confidence="Medium"))
    return result


def check_https_redirect(url, resp, findings):
    p = urlparse(url)
    scheme = p.scheme
    host = p.hostname
    port = p.port
    if scheme == "http":
        if urlparse(resp.url or "").scheme == "https":
            return
        https_url = f"https://{host}" + (f":{port}" if port and port not in (80, 443) else "") + "/"
        hr = http_request(https_url, allow_redirects=True)
        if hr is None:
            record_finding(findings, Finding(
                "http", "HTTPS is not available for the target host", "HIGH", url=url,
                evidence=f"Connecting to {https_url} failed; target is served over plain HTTP.",
                remediation="Deploy a valid TLS certificate and serve all traffic over HTTPS with an HTTP-to-HTTPS redirect.",
                cwe="CWE-319"))
        else:
            record_finding(findings, Finding(
                "http", "Encrypted HTTPS endpoint exists but target URL uses HTTP", "MEDIUM", url=url,
                evidence=f"{https_url} is reachable over HTTPS while scan target {url} uses plain HTTP.",
                remediation="Redirect all HTTP traffic to HTTPS with HSTS.",
                cwe="CWE-319", confidence="Medium"))
    else:
        http_url = f"http://{host}/"
        r = http_request(http_url, allow_redirects=False)
        if r is not None:
            loc = r.headers.get("Location", "")
            if not (r.status_code in (301, 302, 307, 308) and loc.lower().startswith("https://")):
                record_finding(findings, Finding(
                    "http", "HTTP does not redirect to HTTPS", "MEDIUM", url=http_url,
                    evidence=f"HTTP {r.status_code} (Location: {loc or 'none'})",
                    remediation="Configure a permanent redirect from HTTP to HTTPS (301) and enable HSTS.",
                    cwe="CWE-319"))


def parse_robots(origin):
    """Collect robots.txt and sitemap information as reconnaissance (not a finding)."""
    result = {"robots": {}, "sitemap_urls": [], "sitemap_entries": []}
    r = http_request(join_origin(origin, "/robots.txt"))
    if r is None or r.status_code != 200:
        return result
    text = body_text(r)
    ctype = (r.headers.get("Content-Type", "") or "").lower()
    if "text/html" in ctype or text.lstrip().lower().startswith(("<html", "<!doctype")):
        return result
    disallow, allow, sitemaps = [], [], []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, _, val = line.partition(":")
        key_l, val = key.strip().lower(), val.strip()
        if key_l == "disallow" and val:
            disallow.append(val)
        elif key_l == "allow" and val:
            allow.append(val)
        elif key_l == "sitemap" and val:
            sitemaps.append(val)
    result["robots"] = {"disallow": disallow[:100], "allow": allow[:100], "sitemaps": sitemaps[:20]}
    sitemap_candidates = sitemaps or [join_origin(origin, "/sitemap.xml")]
    entries = []
    for sm in sitemap_candidates[:2]:
        if not sm.startswith(("http://", "https://")):
            sm = urljoin(origin + "/", sm)
        sr = http_request(sm, timeout=min(8, CFG.timeout), max_bytes=1_000_000)
        if sr is None or sr.status_code != 200:
            continue
        stext = body_text(sr)
        locs = re.findall(r"<loc>\s*(.*?)\s*</loc>", stext, re.I | re.S)
        for loc in locs:
            loc = loc.strip()
            if loc.startswith(("http://", "https://")) and loc not in entries:
                entries.append(loc)
            if len(entries) >= 100:
                break
        if len(entries) >= 100:
            break
    result["sitemap_urls"] = sitemaps[:20]
    result["sitemap_entries"] = entries[:100]
    if disallow or sitemaps or entries:
        info(f"[+] robots.txt parsed: {len(disallow)} disallow rule(s), {len(sitemaps)} sitemap reference(s)")
        if entries:
            info(f"[+] sitemap entries discovered: {len(entries)}")
    return result


# ============================================================
# TECHNOLOGY / CMS DETECTION
# ============================================================

TECH_DEFS = [
    # Frontend frameworks and libraries
    ("Next.js", "frontend", r"__next_data__|/_next/static/|x-nextjs-"),
    ("React", "frontend", r"react(?:-dom)?(?:\.production|\.development)?(?:\.min)?\.js|data-reactroot|data-react-helmet|__react"),
    ("Vue.js", "frontend", r"vue(?:\.runtime)?(?:\.global)?(?:\.min)?\.js|data-v-[0-9a-f]{6,}|__vue__"),
    ("Nuxt", "frontend", r"__nuxt__|/_nuxt/|nuxt\.js"),
    ("Angular", "frontend", r"ng-version=|angular(?:\.min)?\.js|ng-app|_nghost-"),
    ("SvelteKit", "frontend", r"__sveltekit|sveltekit"),
    ("Astro", "frontend", r"astro-island|data-astro-"),
    ("Gatsby", "frontend", r"___gatsby|gatsby-"),
    ("Remix", "frontend", r"__remixcontext|remix-run"),
    ("jQuery", "frontend", r"jquery(?:[-.]?\d[\d.]*)?(?:\.min)?\.js|jquery/"),
    ("Bootstrap", "frontend", r"bootstrap(?:\.bundle)?(?:\.min)?\.(?:js|css)|bootstrap@"),
    ("Tailwind CSS", "frontend", r"tailwind(?:\.min)?\.css|tailwindcss"),
    ("Alpine.js", "frontend", r"alpine(?:\.min)?\.js|x-data="),
    ("htmx", "frontend", r"htmx(?:\.min)?\.js|hx-get="),
    ("Lodash", "frontend", r"lodash(?:\.min)?\.js"),
    ("Moment.js", "frontend", r"moment(?:\.min)?\.js"),
    ("D3.js", "frontend", r"d3(?:\.min)?\.js"),
    ("Three.js", "frontend", r"three(?:\.min)?\.js"),
    ("Chart.js", "frontend", r"chart(?:\.min)?\.js"),
    ("Webpack", "frontend", r"webpack|__webpack_require__"),
    ("Vite", "frontend", r"/@vite/|vite/client"),
    # Backend
    ("PHP", "backend", r"x-powered-by: php|phpsessid|\.php(?:[?\"'#]|$)"),
    ("Laravel", "backend", r"laravel_session|xsrf-token"),
    ("Django", "backend", r"csrftoken|django"),
    ("Flask", "backend", r"x-powered-by: flask|flask-session|werkzeug"),
    ("Ruby on Rails", "backend", r"_rails_session|x-runtime"),
    ("Express", "backend", r"x-powered-by: express"),
    ("ASP.NET", "backend", r"asp\.net|x-aspnet|__viewstate|x-powered-by: asp"),
    ("Spring", "backend", r"jsessionid|x-application-context|whitelabel error page"),
    # Web servers
    ("Nginx", "server", r"server: nginx"),
    ("Apache", "server", r"server: apache"),
    ("Microsoft IIS", "server", r"server: microsoft-iis"),
    ("Caddy", "server", r"server: caddy"),
    ("LiteSpeed", "server", r"server: litespeed"),
    ("OpenResty", "server", r"server: openresty"),
    ("Tomcat", "server", r"server: apache-coyote|server: tomcat"),
    ("Jetty", "server", r"server: jetty"),
    ("Werkzeug", "server", r"server: werkzeug"),
    ("Gunicorn", "server", r"server: gunicorn"),
    ("Uvicorn", "server", r"server: uvicorn"),
    # CMS and site builders
    ("WordPress", "cms", r"wp-content|wp-includes|wp-json|wordpress"),
    ("Drupal", "cms", r"drupal|sites/default/files"),
    ("Joomla", "cms", r"joomla|/media/com_|/components/com_"),
    ("Magento", "cms", r"magento|mage/cookies|/static/version\d+/frontend/"),
    ("Shopify", "cms", r"cdn\.shopify\.com|shopify"),
    ("Wix", "cms", r"wixstatic|wix\.com"),
    ("Squarespace", "cms", r"squarespace"),
    ("Ghost", "cms", r"generator[^>]{0,120}ghost|ghost\.org/"),
    ("Webflow", "cms", r"webflow"),
    ("HubSpot CMS", "cms", r"hubspot"),
    ("TYPO3", "cms", r"typo3"),
    ("PrestaShop", "cms", r"prestashop"),
    ("OpenCart", "cms", r"opencart"),
    ("Moodle", "cms", r"moodle"),
    ("MediaWiki", "cms", r"mediawiki|wgscript"),
    ("Blogger", "cms", r"blogspot|blogger\.com"),
    # CDN / WAF
    ("Cloudflare", "cdn", r"server: cloudflare|cf-ray|__cf_bm|cf-cache-status"),
    ("Amazon CloudFront", "cdn", r"x-amz-cf-id|x-cache:.*cloudfront|cloudfront"),
    ("Akamai", "cdn", r"akamai|x-akamai"),
    ("Fastly", "cdn", r"fastly|x-fastly|x-served-by:.*cache"),
    ("Sucuri", "cdn", r"x-sucuri-id|sucuri"),
    ("Imperva", "cdn", r"incap_ses|visid_incap|imperva"),
    ("Bunny CDN", "cdn", r"bunnycdn|bunny\.net"),
    ("KeyCDN", "cdn", r"keycdn"),
    # Hosting / cloud
    ("Vercel", "hosting", r"server: vercel|x-vercel-id"),
    ("Netlify", "hosting", r"server: netlify|x-nf-"),
    ("GitHub Pages", "hosting", r"server: github\.com"),
    ("Microsoft Azure", "hosting", r"x-azure|azurefd|azurewebsites"),
    ("Google Cloud", "hosting", r"server: gws|x-goog-|googleusercontent"),
    ("Amazon Web Services", "hosting", r"server: amazons3|x-amz-request-id|x-amz-id-2"),
    # Analytics
    ("Google Analytics", "analytics", r"google-analytics\.com|gtag\(|ga\.js"),
    ("Google Tag Manager", "analytics", r"googletagmanager\.com|gtm\.js"),
    ("Facebook Pixel", "analytics", r"connect\.facebook\.net|fbq\(|fbevents\.js"),
    ("Hotjar", "analytics", r"hotjar"),
    ("Mixpanel", "analytics", r"mixpanel"),
    ("Segment", "analytics", r"segment\.com|analytics\.js"),
    ("Sentry", "analytics", r"sentry\.io|sentry-cdn|@sentry/"),
    ("Plausible", "analytics", r"plausible\.io"),
    ("Matomo", "analytics", r"matomo|piwik"),
    ("Cloudflare Insights", "analytics", r"static\.cloudflareinsights\.com|beacon\.min\.js"),
    # Payments
    ("Stripe", "payments", r"js\.stripe\.com|stripe\.js"),
    ("PayPal", "payments", r"paypal(?:\.com|objects)"),
    ("Razorpay", "payments", r"razorpay"),
    # Security widgets
    ("reCAPTCHA", "security", r"recaptcha|gstatic\.com/recaptcha"),
    ("hCaptcha", "security", r"hcaptcha"),
    ("Cloudflare Turnstile", "security", r"challenges\.cloudflare\.com/turnstile|turnstile"),
]

CMS_NAMES = (
    "WordPress", "Drupal", "Joomla", "Magento", "Shopify", "Wix", "Squarespace",
    "Ghost", "Webflow", "HubSpot CMS", "TYPO3", "PrestaShop", "OpenCart",
    "Moodle", "MediaWiki", "Blogger",
)


def detect_technologies(url, resp, html):
    print_section("TECHNOLOGY STACK DETECTION")
    categories = ("frontend", "backend", "cms", "server", "cdn", "hosting",
                  "analytics", "payments", "security")
    tech = {cat: [] for cat in categories}
    header_blob = "\n".join(f"{k.lower()}: {str(v).lower()}" for k, v in resp.headers.items())
    cookie_names = " ".join(
        raw.split(";", 1)[0].split("=", 1)[0].strip().lower()
        for raw in (getattr(resp, "_set_cookie_headers", []) or [])
    )
    blob = header_blob + "\n" + (html or "").lower() + "\n" + cookie_names
    for name, category, pattern in TECH_DEFS:
        try:
            if re.search(pattern, blob, re.I) and name not in tech[category]:
                tech[category].append(name)
        except re.error:
            continue

    # Generator meta tag (often carries CMS name and version)
    try:
        soup = BeautifulSoup(html or "", "html.parser")
        gen = soup.find("meta", attrs={"name": re.compile(r"^generator$", re.I)})
        if gen and gen.get("content"):
            gen_content = gen.get("content", "")
            for cms_name in CMS_NAMES:
                if cms_name.lower() in gen_content.lower() and cms_name not in tech["cms"]:
                    tech["cms"].append(cms_name)
            tech["_generator"] = gen_content
    except Exception:
        pass

    for cat in categories:
        if tech.get(cat):
            print(Fore.GREEN + f"\n[{cat.upper()}]")
            for item in tech[cat]:
                print(Fore.CYAN + f"  -> {item}")
    if tech.get("_generator"):
        info(f"[+] Generator meta: {tech['_generator']}")
    if not any(tech.get(cat) for cat in categories):
        warn("[~] No known technologies fingerprinted from response")
    return tech


def detect_cms(origin, tech, html, findings):
    cms_list = list(tech.get("cms", []))
    if not cms_list:
        r = http_request(join_origin(origin, "/wp-login.php"))
        if r is not None and r.status_code == 200:
            text = body_text(r).lower()
            if "wp-submit" in text or "wordpress" in text:
                cms_list.append("WordPress")
    if not cms_list:
        r = http_request(join_origin(origin, "/administrator/"))
        if r is not None and r.status_code == 200:
            text = body_text(r).lower()
            if "joomla" in text or "com_login" in text:
                cms_list.append("Joomla")
    cms = ", ".join(cms_list) if cms_list else "Unknown"
    good(f"[+] CMS: {cms}")
    if tech.get("_generator"):
        good(f"[+] Generator: {tech['_generator']}")
    return cms


def estimate_users(origin, cms):
    if "WordPress" not in cms:
        return "Unknown"
    r = http_request(join_origin(origin, "/wp-json/wp/v2/users?per_page=100"))
    if r is None or r.status_code != 200:
        return "Unknown"
    try:
        total = r.headers.get("X-WP-Total")
        if total and str(total).isdigit():
            return str(total)
        data = r.json()
        if isinstance(data, list):
            return len(data)
    except Exception:
        pass
    return "Unknown"


# ============================================================
# EXPOSURE PROBES, ADMIN PANEL DISCOVERY, WORDPRESS, GRAPHQL
# ============================================================

REMEDIATION_BY_CATEGORY = {
    "exposure": "Remove the file from the public web root, rotate any credentials it contains, and exclude configuration/backup files from deployments.",
    "actuator": "Restrict Spring Boot Actuator endpoints to trusted internal networks and disable env, heapdump and mappings in production.",
    "api-docs": "Disable public API documentation in production or restrict it behind authentication.",
    "dirlisting": "Disable directory listing in the web server configuration (Apache: Options -Indexes; Nginx: autoindex off).",
    "diagnostics": "Remove diagnostic scripts such as phpinfo from production and restrict server-status/server-info to localhost.",
    "admin": "Restrict administrative interfaces by IP allowlist or VPN, enforce MFA and rate limiting, and avoid default admin paths.",
}

ENV_PATTERN = r"(?im)^\s*(?:APP_KEY|APP_SECRET|DB_PASSWORD|DB_HOST|DB_DATABASE|DATABASE_URL|AWS_SECRET_ACCESS_KEY|AWS_ACCESS_KEY_ID|SECRET_KEY|PRIVATE_KEY|STRIPE_SECRET|OPENAI_API_KEY|JWT_SECRET|MAIL_PASSWORD|REDIS_URL)\s*="

SENSITIVE_PROBES = [
    ("/.env", "Exposed .env configuration file", "CRITICAL", [ENV_PATTERN], None, "exposure", "CWE-538"),
    ("/.env.local", "Exposed .env.local configuration file", "HIGH", [ENV_PATTERN], None, "exposure", "CWE-538"),
    ("/.env.production", "Exposed .env.production configuration file", "HIGH", [ENV_PATTERN], None, "exposure", "CWE-538"),
    ("/.env.dev", "Exposed .env.dev configuration file", "HIGH", [ENV_PATTERN], None, "exposure", "CWE-538"),
    ("/.env.bak", "Exposed .env backup file", "HIGH", [ENV_PATTERN], None, "exposure", "CWE-538"),
    ("/.git/config", "Exposed Git configuration (.git/config)", "HIGH",
     [r"(?im)^\s*\[core\]", r"repositoryformatversion"], None, "exposure", "CWE-538"),
    ("/.git/HEAD", "Exposed Git repository metadata (.git/HEAD)", "MEDIUM",
     [r"(?m)^ref:\s+refs/"], None, "exposure", "CWE-538"),
    ("/.svn/entries", "Exposed SVN metadata (.svn/entries)", "MEDIUM",
     [r"(?m)^(?:dir|file)$", r"svn:"], None, "exposure", "CWE-538"),
    ("/.DS_Store", "Exposed .DS_Store file", "LOW", [], [b"\x00\x00\x00\x01Bud1"], "exposure", "CWE-538"),
    ("/wp-config.php.bak", "WordPress configuration backup exposed (wp-config.php.bak)", "CRITICAL",
     [r"(?i)DB_NAME|DB_PASSWORD|table_prefix"], None, "exposure", "CWE-538"),
    ("/wp-config.php~", "WordPress configuration backup exposed (wp-config.php~)", "CRITICAL",
     [r"(?i)DB_NAME|DB_PASSWORD|table_prefix"], None, "exposure", "CWE-538"),
    ("/wp-config.php.old", "WordPress configuration backup exposed (wp-config.php.old)", "CRITICAL",
     [r"(?i)DB_NAME|DB_PASSWORD|table_prefix"], None, "exposure", "CWE-538"),
    ("/wp-config.php.save", "WordPress configuration backup exposed (wp-config.php.save)", "CRITICAL",
     [r"(?i)DB_NAME|DB_PASSWORD|table_prefix"], None, "exposure", "CWE-538"),
    ("/backup.zip", "Exposed backup archive (backup.zip)", "HIGH", [], [b"PK\x03\x04"], "exposure", "CWE-538"),
    ("/backup.sql", "Exposed SQL dump (backup.sql)", "HIGH",
     [r"(?i)INSERT INTO|CREATE TABLE|-- MySQL dump|PostgreSQL database dump"], None, "exposure", "CWE-538"),
    ("/database.sql", "Exposed SQL dump (database.sql)", "HIGH",
     [r"(?i)INSERT INTO|CREATE TABLE|-- MySQL dump|PostgreSQL database dump"], None, "exposure", "CWE-538"),
    ("/dump.sql", "Exposed SQL dump (dump.sql)", "HIGH",
     [r"(?i)INSERT INTO|CREATE TABLE|-- MySQL dump|PostgreSQL database dump"], None, "exposure", "CWE-538"),
    ("/phpinfo.php", "phpinfo() output exposed", "MEDIUM",
     [r"(?i)phpinfo\(\)|PHP Version =>|php\.ini"], None, "diagnostics", "CWE-200"),
    ("/server-status", "Apache server-status page exposed", "MEDIUM",
     [r"(?i)Apache Server Status"], None, "diagnostics", "CWE-200"),
    ("/server-info", "Apache server-info page exposed", "MEDIUM",
     [r"(?i)Apache Server Information"], None, "diagnostics", "CWE-200"),
    ("/actuator", "Spring Boot Actuator endpoint exposed", "MEDIUM",
     [r'"_links"\s*:\s*\{', r'"self"\s*:\s*\{'], None, "actuator", "CWE-200"),
    ("/actuator/env", "Spring Boot Actuator env endpoint exposed", "HIGH",
     [r"activeProfiles|propertySources"], None, "actuator", "CWE-200"),
    ("/actuator/heapdump", "Spring Boot heap dump exposed", "CRITICAL", [], [b"JAVA PROFILE"], "actuator", "CWE-200"),
    ("/actuator/health", "Spring Boot Actuator health endpoint exposed", "LOW",
     [r'"status"\s*:\s*"(?:UP|DOWN|OUT_OF_SERVICE)"'], None, "actuator", "CWE-200"),
    ("/actuator/mappings", "Spring Boot Actuator mappings endpoint exposed", "MEDIUM",
     [r'"mappings"|"dispatcherServlets"|"contexts"'], None, "actuator", "CWE-200"),
    ("/swagger-ui.html", "Swagger UI exposed", "LOW", [r"(?i)swagger"], None, "api-docs", "CWE-200"),
    ("/swagger-ui/index.html", "Swagger UI exposed", "LOW", [r"(?i)swagger"], None, "api-docs", "CWE-200"),
    ("/swagger.json", "Swagger/OpenAPI specification exposed", "LOW",
     [r'"swagger"\s*:\s*"|"openapi"\s*:\s*"'], None, "api-docs", "CWE-200"),
    ("/openapi.json", "OpenAPI specification exposed", "LOW",
     [r'"openapi"\s*:\s*"|"swagger"\s*:\s*"'], None, "api-docs", "CWE-200"),
    ("/v2/api-docs", "Springfox API documentation exposed", "LOW",
     [r'"swagger"\s*:\s*"|"basePath"'], None, "api-docs", "CWE-200"),
    ("/v3/api-docs", "Springdoc OpenAPI documentation exposed", "LOW",
     [r'"openapi"\s*:\s*"'], None, "api-docs", "CWE-200"),
    ("/.aws/credentials", "AWS credentials file exposed", "CRITICAL",
     [r"(?i)aws_access_key_id|aws_secret_access_key"], None, "exposure", "CWE-538"),
    ("/.docker/config.json", "Docker client configuration exposed", "CRITICAL",
     [r'"auths"\s*:'], None, "exposure", "CWE-538"),
    ("/docker-compose.yml", "Docker Compose file exposed", "MEDIUM",
     [r"(?m)^\s*services\s*:"], None, "exposure", "CWE-538"),
    ("/Dockerfile", "Dockerfile exposed", "LOW",
     [r"(?m)^\s*FROM\s+\S+"], None, "exposure", "CWE-538"),
    ("/.npmrc", "npm configuration with auth token exposed", "HIGH",
     [r"_authToken\s*=|_auth\s*="], None, "exposure", "CWE-538"),
    ("/crossdomain.xml", "Permissive crossdomain.xml policy", "LOW",
     [r'(?i)allow-access-from\s+domain=["\']\*["\']'], None, "exposure", "CWE-942"),
    ("/clientaccesspolicy.xml", "Permissive clientaccesspolicy.xml policy", "LOW",
     [r'(?i)domain=["\']\*["\']'], None, "exposure", "CWE-942"),
]

DIR_LISTING_SIGNATURES = [
    r"(?i)<title>\s*Index of /",
    r"(?i)<h1>\s*Index of /",
    r"(?i)Directory Listing For",
    r"\[To Parent Directory\]",
]

DIR_LISTING_PROBES = [
    (f"/{d}/", f"Directory listing enabled: /{d}/", "MEDIUM", DIR_LISTING_SIGNATURES, None, "dirlisting", "CWE-548")
    for d in ("uploads", "files", "backup", "backups", "images", "static", "assets",
              "js", "css", "logs", "tmp", "wp-content/uploads")
]

ALL_PROBES = SENSITIVE_PROBES + DIR_LISTING_PROBES

ADMIN_PATHS = [
    "/admin", "/admin/", "/admin/login", "/administrator/", "/wp-admin/", "/wp-login.php",
    "/login", "/backend", "/manager/html", "/panel", "/cpanel", "/webadmin", "/dashboard",
    "/admincp", "/controlpanel", "/adminarea", "/phpmyadmin/", "/pma/", "/grafana/",
    "/kibana/", "/jenkins/", "/portainer/", "/webmin/", "/user/login", "/server-manager/",
]


def get_soft404_baseline(origin):
    token = "".join(random.choices(string.ascii_lowercase + string.digits, k=14))
    url = join_origin(origin, f"/webscan-{token}-notfound")
    r = http_request(url, allow_redirects=False)
    if r is None:
        return None
    text = body_text(r)
    return {
        "status": r.status_code,
        "len": len(text),
        "title": extract_title(text),
        "hash": hashlib.sha256(text.encode("utf-8", "ignore")).hexdigest(),
        "norm": re.sub(r"\s+", " ", text).strip()[:3000],
    }


def is_soft_404(text, status, baseline):
    if status != 200 or not baseline or baseline.get("status") != 200:
        return False
    norm = re.sub(r"\s+", " ", text).strip()
    if hashlib.sha256(text.encode("utf-8", "ignore")).hexdigest() == baseline.get("hash"):
        return True
    blen = baseline.get("len", 0)
    if blen > 0 and abs(len(text) - blen) <= max(40, 0.12 * blen):
        if extract_title(text) == baseline.get("title", ""):
            a = norm[:2000]
            b = baseline.get("norm", "")[:2000]
            if a and b:
                return difflib.SequenceMatcher(None, a, b).ratio() > 0.82
    return False


def _probe_worker(item, origin, baseline):
    path, title, severity, signatures, magic, category, cwe = item
    url = join_origin(origin, path)
    r = http_request(url, allow_redirects=False)
    if r is None or r.status_code != 200:
        return None
    raw = r.content or b""
    magic_matched = bool(magic and any(raw.startswith(m) for m in magic))
    if magic and not magic_matched:
        return None
    text = body_text(r)
    if not magic_matched and is_soft_404(text, 200, baseline):
        return None
    matched = "binary-file-signature" if magic_matched else None
    if matched is None:
        for sig in signatures:
            try:
                if re.search(sig, text, re.I | re.M):
                    matched = f"/{sig[:80]}/"
                    break
            except re.error:
                continue
    if matched is None:
        return None
    return Finding(
        category=category, title=title, severity=severity, url=url,
        evidence=f"HTTP 200 from {url} matched signature {matched}",
        remediation=REMEDIATION_BY_CATEGORY.get(category, "Remove or restrict access to the exposed resource."),
        cwe=cwe, confidence="High" if severity in ("CRITICAL", "HIGH") else "Medium")


def run_sensitive_probes(origin, baseline, findings):
    results = []
    max_workers = max(2, min(12, CFG.threads))
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [executor.submit(_probe_worker, item, origin, baseline) for item in ALL_PROBES]
        for future in as_completed(futures):
            try:
                res = future.result()
            except Exception:
                res = None
            if res:
                results.append(res)
    for f in results:
        record_finding(findings, f, notify=True)
    if not results:
        good("[+] No exposed sensitive files or directory listings detected")
    return results


def _admin_worker(path, origin, baseline):
    url = join_origin(origin, path)
    r = http_request(url, allow_redirects=False, timeout=min(CFG.timeout, 8))
    if r is None:
        return None
    status = r.status_code
    text = body_text(r)
    loc = r.headers.get("Location", "")
    severity = None
    evidence = ""
    if status in (401, 403):
        severity = "LOW"
        evidence = f"HTTP {status} at {url} (restricted admin path exists)"
    elif status in (301, 302, 303, 307, 308) and loc:
        loc_l = loc.lower()
        if any(k in loc_l for k in ("login", "signin", "sign-in", "auth", "sso", "admin", "dashboard", "wp-login")):
            severity = "LOW"
            evidence = f"HTTP {status} redirects to {loc}"
    elif status == 200:
        if is_soft_404(text, 200, baseline):
            return None
        title = extract_title(text)
        login_marker = re.search(
            r"type=[\"']?password|name=[\"']?pass(?:word)?[\"']?|id=[\"']?password|wp-submit|loginform|sign in to",
            text, re.I)
        title_marker = re.search(r"login|sign in|admin|dashboard|control panel|phpmyadmin|grafana|kibana|jenkins|portainer|webmin",
                                 f"{title} {url}", re.I)
        if login_marker or (title_marker and re.search(r"<form|password", text, re.I)):
            severity = "MEDIUM" if "phpmyadmin" in text.lower() or "phpmyadmin" in path.lower() else "LOW"
            evidence = f"HTTP 200 at {url} (title: {title or 'none'})"
    if not severity:
        return None
    return Finding(
        category="admin", title=f"Admin/login interface discovered: {path}", severity=severity, url=url,
        evidence=evidence,
        remediation=REMEDIATION_BY_CATEGORY["admin"], cwe="CWE-200", confidence="Medium")


def run_admin_checks(origin, baseline, findings):
    results = []
    with ThreadPoolExecutor(max_workers=max(2, min(10, CFG.threads))) as executor:
        futures = [executor.submit(_admin_worker, path, origin, baseline) for path in ADMIN_PATHS]
        for future in as_completed(futures):
            try:
                res = future.result()
            except Exception:
                res = None
            if res:
                results.append(res)
    for f in results:
        record_finding(findings, f, notify=True)
    if not results:
        good("[+] No admin/login interfaces discovered at common paths")
    return results


def check_graphql(origin, findings):
    url = join_origin(origin, "/graphql")
    payload = json.dumps({"query": "query { __schema { queryType { name } } }"})
    r = http_request(url, method="POST", data=payload,
                     headers={"Content-Type": "application/json", "Accept": "application/json"})
    if r is None:
        return
    ctype = (r.headers.get("Content-Type", "") or "").lower()
    text = body_text(r)
    if "json" not in ctype and not text.lstrip().startswith(("{", "[")):
        return
    try:
        data = r.json()
    except Exception:
        return
    if not isinstance(data, dict):
        return
    if isinstance(data.get("data"), dict) and "__schema" in data["data"]:
        record_finding(findings, Finding(
            "graphql", "GraphQL introspection is enabled", "MEDIUM", url=url,
            evidence=f"Introspection query returned schema data: {str(data)[:200]}",
            remediation="Disable GraphQL introspection in production and enforce query depth/complexity limits and authorization.",
            cwe="CWE-200", confidence="High"))
    elif data.get("errors"):
        messages = " ".join(str(e.get("message", "")) for e in data["errors"] if isinstance(e, dict))
        if "introspection" in messages.lower():
            record_finding(findings, Finding(
                "graphql", "GraphQL endpoint detected (introspection disabled)", "INFO", url=url,
                evidence=messages[:200],
                remediation="Ensure GraphQL queries are authenticated, authorized and rate limited.",
                cwe="CWE-200", confidence="Medium"))


def check_wordpress(origin, baseline, findings):
    # REST API user enumeration
    r = http_request(join_origin(origin, "/wp-json/wp/v2/users?per_page=100"))
    if r is not None and r.status_code == 200:
        try:
            data = r.json()
        except Exception:
            data = None
        if isinstance(data, list) and data:
            names = sorted({str(u.get("slug") or u.get("name")) for u in data
                            if isinstance(u, dict) and (u.get("slug") or u.get("name"))})
            if names:
                record_finding(findings, Finding(
                    "cms", "WordPress REST API exposes user accounts", "MEDIUM",
                    url=join_origin(origin, "/wp-json/wp/v2/users"),
                    evidence=f"{len(names)} user(s): {', '.join(names[:20])}",
                    remediation="Restrict unauthenticated access to /wp-json/wp/v2/users (web server rule or security plugin), and enforce strong passwords and MFA.",
                    cwe="CWE-200", confidence="High"))
    # Author enumeration
    r = http_request(join_origin(origin, "/?author=1"), allow_redirects=False)
    if r is not None and r.status_code in (301, 302, 303, 307, 308):
        loc = r.headers.get("Location", "")
        if "/author/" in loc:
            username = loc.rstrip("/").split("/author/")[-1].split("/")[0].split("?")[0]
            record_finding(findings, Finding(
                "cms", "WordPress author enumeration reveals a username", "MEDIUM",
                url=join_origin(origin, "/?author=1"),
                evidence=f"Redirects to {loc} (username: {username or 'unknown'})",
                remediation="Block author enumeration by redirecting /?author=N requests and avoid exposing usernames in author slugs.",
                cwe="CWE-200", confidence="High"))
    # readme.html version disclosure
    r = http_request(join_origin(origin, "/readme.html"))
    if r is not None and r.status_code == 200:
        text = body_text(r)
        if "wordpress" in text.lower() and not is_soft_404(text, 200, baseline):
            m = re.search(r"Version\s+([0-9.]+)", text, re.I)
            ver = m.group(1) if m else "unknown"
            record_finding(findings, Finding(
                "cms", "WordPress readme.html exposes version information", "LOW",
                url=join_origin(origin, "/readme.html"),
                evidence=f"WordPress readme.html accessible (version: {ver})",
                remediation="Remove readme.html from the web root and keep WordPress core, themes and plugins updated.",
                cwe="CWE-200", confidence="Medium"))
    # XML-RPC
    r = http_request(join_origin(origin, "/xmlrpc.php"))
    if r is not None:
        text = body_text(r)
        if r.status_code == 405 or "xml-rpc" in text.lower():
            record_finding(findings, Finding(
                "cms", "WordPress XML-RPC endpoint is enabled", "LOW",
                url=join_origin(origin, "/xmlrpc.php"),
                evidence=f"HTTP {r.status_code} from /xmlrpc.php",
                remediation="Disable XML-RPC if not required (block at web server or use a security plugin), and restrict access to /wp-login.php.",
                cwe="CWE-16", confidence="Medium"))


# ============================================================
# PORT SCANNING
# ============================================================

def _parse_ports(ports):
    result = []
    for item in str(ports).split(","):
        item = item.strip()
        if item.isdigit():
            num = int(item)
            if 1 <= num <= 65535 and num not in result:
                result.append(num)
    return result


def _nmap_scan(ip, port_csv):
    nmap_bin = shutil.which("nmap")
    if not nmap_bin:
        return None
    cmd = [nmap_bin, "-Pn", "-sT", "-T4", "--open", "--max-retries", "1",
           "--host-timeout", "45s", "-p", port_csv, "-oX", "-", ip]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=75)
    except Exception:
        return None
    stdout = proc.stdout or ""
    if "<nmaprun" not in stdout:
        return None
    try:
        root = ET.fromstring(stdout[stdout.index("<?xml"):] if stdout.lstrip().startswith("<?xml") else stdout)
    except Exception:
        try:
            root = ET.fromstring(stdout)
        except Exception:
            return None
    open_ports = []
    for port in root.findall(".//port"):
        state = port.find("state")
        if state is None or state.get("state") != "open":
            continue
        portid = port.get("portid", "?")
        proto = port.get("protocol", "tcp")
        svc = port.find("service")
        name = svc.get("name", "") if svc is not None else ""
        desc = f"{portid}/{proto}"
        if name:
            desc += f" ({name})"
        open_ports.append((int(portid) if portid.isdigit() else 0, desc))
    open_ports.sort()
    return [desc for _, desc in open_ports]


def _socket_scan(ip, ports):
    def check(port):
        try:
            with socket.create_connection((ip, port), timeout=1.2):
                return port
        except Exception:
            return None

    found = []
    with ThreadPoolExecutor(max_workers=max(2, min(64, len(ports) * 2 or 2))) as executor:
        futures = [executor.submit(check, p) for p in ports]
        for future in as_completed(futures):
            try:
                res = future.result()
            except Exception:
                res = None
            if res:
                found.append(res)
    found.sort()
    return [f"{p}/tcp (open)" for p in found]


def scan_ports(ip, ports=None):
    port_list = _parse_ports(ports or CFG.ports)
    if not port_list:
        return "No valid ports specified", []
    port_csv = ",".join(str(p) for p in port_list)
    print_section("PORT SCAN")
    warn(f"[~] Scanning {len(port_list)} TCP ports on {ip}...")
    results = None
    if shutil.which("nmap"):
        results = _nmap_scan(ip, port_csv)
        if results is not None:
            info("[+] Port scan engine: nmap (TCP connect scan)")
    if results is None:
        warn("[!] nmap unavailable or failed; falling back to pure-Python TCP connect scan")
        results = _socket_scan(ip, port_list)
    if results:
        for item in results:
            good(f"[+] Open: {item}")
        return ", ".join(results), results
    good("[+] No open ports found in the selected port set")
    return "No open ports found", []


# ============================================================
# WAYBACK MACHINE
# ============================================================

def get_historical_data(domain):
    print_section("HISTORICAL DATA (Wayback Machine)")
    endpoints = []
    interesting_ext = (".js", ".json", ".xml", ".php", ".asp", ".aspx", ".jsp",
                       ".py", ".rb", ".env", ".config", ".yaml", ".yml", ".bak",
                       ".old", ".zip", ".sql", ".map")
    params = {
        "url": f"*.{domain}/*",
        "output": "json",
        "fl": "original",
        "collapse": "urlkey",
        "filter": "statuscode:200",
        "limit": "400",
    }
    r = http_request("https://web.archive.org/cdx/search/cdx", params=params,
                     timeout=max(20, CFG.timeout * 2), max_bytes=4_000_000)
    if r is None:
        warn("[!] Wayback Machine lookup failed (no response)")
        return endpoints
    if r.status_code != 200:
        warn(f"[!] Wayback Machine returned HTTP {r.status_code}")
        return endpoints
    try:
        data = r.json()
    except Exception:
        warn("[!] Wayback Machine returned a non-JSON response")
        return endpoints
    seen = set()
    if isinstance(data, list):
        for entry in data[1:]:
            if not isinstance(entry, list) or not entry:
                continue
            endpoint = str(entry[0])
            low = endpoint.lower()
            if endpoint in seen:
                continue
            if any(ext in low for ext in interesting_ext):
                seen.add(endpoint)
                endpoints.append(endpoint)
    good(f"[+] Historical interesting URLs found: {len(endpoints)}")
    for endpoint in endpoints[:15]:
        warn(f"  -> {endpoint}")
    return endpoints


# ============================================================
# JAVASCRIPT RECONNAISSANCE
# ============================================================

JS_SECRET_REMEDIATION = (
    "Revoke and rotate the exposed credential immediately, remove secrets from client-side "
    "code, move them to a server-side secret manager/proxy, and add secret scanning to CI/CD."
)


class JSRecon:
    PATTERNS = {
        "private_keys": [
            r"-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP )?PRIVATE KEY-----",
        ],
        "aws_access_key": [
            r"\b((?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASCA)[0-9A-Z]{16})\b",
        ],
        "aws_secret_key": [
            r"(?i)aws_?secret_?(?:access)?_?key[\"']?\s*[:=]\s*[\"']([A-Za-z0-9/+=]{40})[\"']",
        ],
        "google_api_key": [
            r"\b(AIza[0-9A-Za-z\-_]{35})\b",
        ],
        "github_token": [
            r"\b(gh[pousr]_[A-Za-z0-9]{36,255})\b",
            r"\b(github_pat_[A-Za-z0-9_]{82})\b",
        ],
        "gitlab_token": [
            r"\b(glpat-[A-Za-z0-9\-_]{20,})\b",
        ],
        "slack_token": [
            r"\b(xox[baprs]-[A-Za-z0-9\-]{10,})\b",
        ],
        "slack_webhook": [
            r"(https://hooks\.slack\.com/services/[A-Za-z0-9/_\-]+)",
        ],
        "discord_webhook": [
            r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_\-]+)",
        ],
        "stripe_key": [
            r"\b((?:sk|rk)_live_[0-9a-zA-Z]{20,})\b",
        ],
        "sendgrid_key": [
            r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})\b",
        ],
        "twilio_key": [
            r"\b(SK[0-9a-fA-F]{32})\b",
        ],
        "openai_key": [
            r"\b(sk-(?:proj-|admin-|svcacct-)?[A-Za-z0-9_\-]{20,})\b",
        ],
        "anthropic_key": [
            r"\b(sk-ant-[A-Za-z0-9_\-]{20,})\b",
        ],
        "mapbox_secret": [
            r"\b(sk\.eyJ[A-Za-z0-9_\-]{20,})\b",
        ],
        "jwt": [
            r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b",
        ],
        "bearer_token": [
            r"(?i)authorization[\"']?\s*[:=]\s*[\"']Bearer\s+([A-Za-z0-9\-._~+/]{20,}=*)[\"']",
        ],
        "basic_auth_url": [
            r"\b(https?://[^/\s\"'<>:@]+:[^/\s\"'<>@]+@[^/\s\"'<>]+)",
        ],
        "database_urls": [
            r"(?i)\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|mariadb|redis|rediss|amqp|mssql)://[^\s\"'<>]+",
            r"(?i)DATABASE_URL[\"']?\s*[:=]\s*[\"']([^\"']+)[\"']",
        ],
        "firebase_config": [
            r"firebase\.initializeApp\(\{[^}]*apiKey\s*:\s*[\"']([^\"']+)[\"']",
            r"firebaseConfig\s*=\s*\{[^}]*apiKey\s*:\s*[\"']([^\"']+)[\"']",
            r"apiKey\s*:\s*[\"'](AIza[0-9A-Za-z\-_]{35})[\"'][^}]*authDomain",
        ],
        "generic_secret": [
            r"(?i)(?:api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret|secret[_-]?key|private[_-]?key|password|passwd|pwd)[\"']?\s*[:=]\s*[\"']([A-Za-z0-9_\-./+=]{16,})[\"']",
        ],
        "endpoints": [
            r"[\"'](/api/[A-Za-z0-9_\-/{}.?=&:]{2,})[\"']",
            r"[\"'](/v\d+/[A-Za-z0-9_\-/{}.?=&:]{2,})[\"']",
            r"[\"'](/graphql[A-Za-z0-9/_\-]*)",
            r"[\"'](/rest/[A-Za-z0-9/_\-]{2,})[\"']",
            r"[\"'](https?://[^\"']+/(?:api|v\d+|graphql)[^\"']*)[\"']",
        ],
        "emails": [
            r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,24}",
        ],
    }

    SEVERITY = {
        "private_keys": "CRITICAL",
        "aws_access_key": "CRITICAL",
        "aws_secret_key": "CRITICAL",
        "database_urls": "CRITICAL",
        "stripe_key": "CRITICAL",
        "openai_key": "CRITICAL",
        "anthropic_key": "CRITICAL",
        "google_api_key": "HIGH",
        "github_token": "HIGH",
        "gitlab_token": "HIGH",
        "slack_token": "HIGH",
        "sendgrid_key": "HIGH",
        "twilio_key": "HIGH",
        "mapbox_secret": "HIGH",
        "jwt": "HIGH",
        "bearer_token": "HIGH",
        "basic_auth_url": "HIGH",
        "generic_secret": "HIGH",
        "slack_webhook": "MEDIUM",
        "discord_webhook": "MEDIUM",
        "firebase_config": "MEDIUM",
        "endpoints": "INFO",
        "emails": "INFO",
    }

    WEIGHTS = {
        "private_keys": 10, "aws_access_key": 10, "aws_secret_key": 10,
        "database_urls": 10, "stripe_key": 10, "openai_key": 10, "anthropic_key": 10,
        "google_api_key": 8, "github_token": 9, "gitlab_token": 9, "slack_token": 8,
        "sendgrid_key": 8, "twilio_key": 8, "mapbox_secret": 8, "jwt": 9,
        "bearer_token": 8, "basic_auth_url": 9, "generic_secret": 7,
        "slack_webhook": 5, "discord_webhook": 5, "firebase_config": 6,
        "endpoints": 1, "emails": 0,
    }

    CWE = {
        "private_keys": "CWE-321", "aws_access_key": "CWE-798", "aws_secret_key": "CWE-798",
        "database_urls": "CWE-798", "stripe_key": "CWE-798", "openai_key": "CWE-798",
        "anthropic_key": "CWE-798", "google_api_key": "CWE-798", "github_token": "CWE-798",
        "gitlab_token": "CWE-798", "slack_token": "CWE-798", "sendgrid_key": "CWE-798",
        "twilio_key": "CWE-798", "mapbox_secret": "CWE-798", "jwt": "CWE-798",
        "bearer_token": "CWE-798", "basic_auth_url": "CWE-798", "generic_secret": "CWE-798",
        "slack_webhook": "CWE-798", "discord_webhook": "CWE-798", "firebase_config": "CWE-200",
    }

    LABELS = {
        "private_keys": "private key", "aws_access_key": "AWS access key",
        "aws_secret_key": "AWS secret key", "google_api_key": "Google API key",
        "github_token": "GitHub token", "gitlab_token": "GitLab token",
        "slack_token": "Slack token", "slack_webhook": "Slack webhook URL",
        "discord_webhook": "Discord webhook URL", "stripe_key": "Stripe live secret key",
        "sendgrid_key": "SendGrid API key", "twilio_key": "Twilio API key",
        "openai_key": "OpenAI API key", "anthropic_key": "Anthropic API key",
        "mapbox_secret": "Mapbox secret token", "jwt": "JSON Web Token",
        "bearer_token": "Bearer token", "basic_auth_url": "URL with embedded credentials",
        "database_urls": "database connection string", "firebase_config": "Firebase configuration",
        "generic_secret": "hardcoded secret",
    }

    def __init__(self, url, scan_id=None, html=None, findings_out=None, origin=None):
        self.url = url
        self.origin = origin or origin_of(url)
        self.host = urlparse(url).hostname or ""
        self.scan_id = scan_id
        self.html = html
        self.findings_out = findings_out if findings_out is not None else []
        self.js_files = []
        self.source_maps = []
        self.seen = set()
        self._map_seen = set()
        self._extra_findings = []
        self.findings = {cat: [] for cat in self.PATTERNS}
        self._compiled = {
            cat: [re.compile(p, re.I | re.M) for p in pats]
            for cat, pats in self.PATTERNS.items()
        }

    def _same_site(self, other_host):
        if not other_host:
            return False
        if other_host.lower() == self.host.lower():
            return True
        d1 = registrable_domain(self.host)
        d2 = registrable_domain(other_host)
        return bool(d1 and d2 and d1 == d2)

    def discover_js_files(self):
        files = set()
        html = self.html
        if html is None:
            r = http_request(self.url)
            html = body_text(r) if r is not None else ""
            self.html = html
        soup = BeautifulSoup(html or "", "html.parser")
        for script in soup.find_all("script"):
            src = script.get("src")
            if src:
                u = urljoin(self.url, src.strip())
                parsed = urlparse(u)
                if parsed.scheme in ("http", "https") and self._same_site(parsed.hostname):
                    files.add(u)
            if script.string and script.string.strip():
                self._apply_patterns(script.string, self.url)
        for link in soup.find_all("link"):
            href = link.get("href")
            if not href:
                continue
            rel = " ".join(link.get("rel") or []).lower()
            is_script = "modulepreload" in rel or ("preload" in rel and (link.get("as") or "").lower() == "script")
            if is_script:
                u = urljoin(self.url, href.strip())
                parsed = urlparse(u)
                if parsed.scheme in ("http", "https") and self._same_site(parsed.hostname):
                    files.add(u)
        for m in re.finditer(r"serviceWorker\.register\(\s*[\"']([^\"']+)[\"']", html or ""):
            u = urljoin(self.url, m.group(1))
            parsed = urlparse(u)
            if parsed.scheme in ("http", "https") and self._same_site(parsed.hostname):
                files.add(u)
        self.js_files = sorted(files)[:80]
        return self.js_files

    def _analyze_source_map(self, map_url, js_url):
        if map_url in self._map_seen:
            return
        parsed = urlparse(map_url)
        if parsed.scheme not in ("http", "https") or not self._same_site(parsed.hostname):
            return
        self._map_seen.add(map_url)
        r = http_request(map_url, timeout=max(CFG.timeout, 10), max_bytes=8_000_000)
        if r is None or r.status_code != 200:
            return
        text = body_text(r)
        if not text.lstrip().startswith(("{", "[")):
            return
        try:
            data = json.loads(text)
        except Exception:
            data = None
        has_source_content = False
        if isinstance(data, dict):
            contents = data.get("sourcesContent") or []
            has_source_content = any(isinstance(s, str) and s.strip() for s in contents)
        self.source_maps.append({
            "url": map_url, "source": js_url, "sources_content": has_source_content,
            "size": len(text),
        })
        if has_source_content:
            self._extra_findings.append(Finding(
                "javascript", "JavaScript source map exposes original source code", "MEDIUM",
                url=map_url,
                evidence=f"Source map {map_url} (referenced by {js_url}) contains embedded sourcesContent.",
                remediation="Do not publish source maps with sourcesContent in production, or restrict .map files at the web server/CDN.",
                cwe="CWE-540", confidence="High"))
        self._apply_patterns(text, map_url)

    def analyze_js_file(self, js_url):
        r = http_request(js_url, timeout=max(CFG.timeout, 10), max_bytes=5_000_000)
        if r is None or r.status_code != 200:
            return
        ctype = (r.headers.get("Content-Type", "") or "").lower()
        content = body_text(r)
        if "text/html" in ctype and "<html" in content[:600].lower():
            return
        original = content
        if jsbeautifier is not None and len(content) < 1_500_000:
            try:
                content = jsbeautifier.beautify(content)
            except Exception:
                pass
        self._apply_patterns(content, js_url)
        for m in re.finditer(r"//[#@]\s*sourceMappingURL=([^\s'\"]+)", original):
            sm = m.group(1).strip()
            if sm.startswith("data:"):
                continue
            self._analyze_source_map(urljoin(js_url, sm), js_url)

    def _apply_patterns(self, content, source_url):
        if not content:
            return
        for cat, regexes in self._compiled.items():
            for rx in regexes:
                try:
                    matches = rx.finditer(content)
                except Exception:
                    continue
                for m in matches:
                    try:
                        value = m.group(1) if rx.groups >= 1 and m.group(1) is not None else m.group(0)
                    except Exception:
                        value = m.group(0)
                    if isinstance(value, tuple):
                        value = " | ".join(str(v) for v in value if v)
                    value = str(value).strip()
                    if not self._is_valid_finding(value, cat):
                        continue
                    key = (cat, value)
                    if key in self.seen:
                        continue
                    self.seen.add(key)
                    if len(self.findings[cat]) >= 100:
                        continue
                    sev = self.SEVERITY.get(cat, "LOW")
                    self.findings[cat].append({
                        "url": source_url, "value": value[:300], "category": cat, "severity": sev,
                    })
                    if self.scan_id and cat not in ("endpoints", "emails"):
                        try:
                            save_js_finding(self.scan_id, source_url, cat, value[:200], sev)
                        except Exception:
                            pass

    def _is_valid_finding(self, value, category):
        v = value.strip()
        if len(v) < 6:
            return False
        if category == "emails":
            if len(v) > 100:
                return False
            if re.search(r"\.(?:png|jpe?g|gif|svg|webp|css|js|json|woff2?|ttf|map)$", v, re.I):
                return False
            return bool(re.match(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}$", v))
        if category == "endpoints":
            if len(v) < 4 or len(v) > 300:
                return False
            if re.search(r"\$\{|<%|%7b", v, re.I):
                return False
            return True
        low = v.lower()
        placeholders = (
            "example", "sample", "placeholder", "changeme", "change_me", "change-me",
            "your_", "your-", "yourkey", "insert_", "todo", "dummy", "xxxx", "****",
            "redacted", "${", "process.env", "import.meta", "undefined", "null",
            "function", "return ", "<", ">",
        )
        if any(p in low for p in placeholders):
            return False
        if low in ("secret", "password", "token", "apikey", "api_key", "key", "test", "true", "false"):
            return False
        if category == "generic_secret":
            if len(v) < 12 or len(set(v.lower())) < 5:
                return False
            if shannon_entropy(v) < 3.2:
                return False
        if category in ("aws_access_key", "google_api_key", "github_token", "stripe_key", "openai_key"):
            if len(set(v)) < 8:
                return False
        return True

    def run_full_recon(self):
        print_section("JAVASCRIPT RECONNAISSANCE")
        if self.html is None:
            r = http_request(self.url)
            self.html = body_text(r) if r is not None else ""
        self.discover_js_files()
        good(f"[+] JavaScript files discovered: {len(self.js_files)}")
        if self.js_files:
            warn(f"[~] Analyzing {len(self.js_files)} JavaScript file(s) for secrets and endpoints...")
            with ThreadPoolExecutor(max_workers=max(2, min(10, CFG.threads))) as executor:
                futures = [executor.submit(self.analyze_js_file, js_url) for js_url in self.js_files]
                for future in as_completed(futures):
                    try:
                        future.result()
                    except Exception:
                        pass
        for extra in self._extra_findings:
            record_finding(self.findings_out, extra, notify=True)

        for cat, items in self.findings.items():
            if not items:
                continue
            unique_values = []
            seen = set()
            for item in items:
                if item["value"] not in seen:
                    seen.add(item["value"])
                    unique_values.append(item["value"])
            if cat == "endpoints":
                record_finding(self.findings_out, Finding(
                    "javascript", f"{len(unique_values)} API endpoint(s) discovered in client-side JavaScript",
                    "INFO", url=self.url, evidence=", ".join(unique_values[:8])[:400],
                    remediation="Review exposed API endpoints for missing authorization, excessive data exposure and debug functionality.",
                    cwe="CWE-200", confidence="Medium"), notify=False)
            elif cat == "emails":
                record_finding(self.findings_out, Finding(
                    "javascript", f"{len(unique_values)} email address(es) discovered in client-side JavaScript",
                    "INFO", url=self.url, evidence=", ".join(unique_values[:8])[:400],
                    remediation="Remove unnecessary email addresses from client-side code to reduce phishing and spam exposure.",
                    cwe="CWE-200", confidence="Low"), notify=False)
            elif cat in self.LABELS:
                severity = self.SEVERITY.get(cat, "MEDIUM")
                record_finding(self.findings_out, Finding(
                    "javascript", f"Hardcoded {self.LABELS[cat]} found in client-side JavaScript",
                    severity, url=items[0]["url"],
                    evidence=(f"{len(unique_values)} unique value(s) in {len(items)} location(s). "
                              f"Examples: " + "; ".join(unique_values[:3]))[:500],
                    remediation=JS_SECRET_REMEDIATION, cwe=self.CWE.get(cat, "CWE-798"),
                    confidence="High" if len(unique_values) <= 3 else "Medium"), notify=False)

        report = self.generate_report()
        self.display_results(report)
        return report

    def generate_report(self):
        report = {
            "total_js_files": len(self.js_files),
            "source_maps": self.source_maps,
            "sensitive_findings": {},
            "api_endpoints": [],
            "risk_score": 0,
            "findings_by_severity": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
        }
        total_risk = 0
        for category, findings in self.findings.items():
            if not findings:
                continue
            unique_values = list(dict.fromkeys(f["value"] for f in findings))
            report["sensitive_findings"][category] = {
                "count": len(findings),
                "unique_count": len(unique_values),
                "examples": unique_values[:5],
            }
            report["findings_by_severity"][self.SEVERITY.get(category, "LOW")] += len(unique_values)
            total_risk += min(len(unique_values), 5) * self.WEIGHTS.get(category, 2)
            if category == "endpoints":
                report["api_endpoints"] = unique_values[:100]
        report["risk_score"] = min(100, total_risk)
        return report

    def display_results(self, report=None):
        report = report or self.generate_report()
        print(Fore.CYAN + "\n" + "-" * 60)
        print(Fore.CYAN + " JS RECON RESULTS")
        print(Fore.CYAN + "-" * 60)
        good(f"[+] JS files analyzed: {report['total_js_files']} | source maps exposed: {len(report['source_maps'])}")
        good(f"[+] JS-only risk score: {report['risk_score']}/100")
        sev_line = "  ".join(f"{sev}={cnt}" for sev, cnt in report["findings_by_severity"].items())
        info(f"[~] JS findings by severity: {sev_line}")
        shown = 0
        for category, data in report["sensitive_findings"].items():
            if category in ("endpoints", "emails"):
                continue
            shown += 1
            color = SEVERITY_COLORS.get(self.SEVERITY.get(category, "LOW"), Fore.YELLOW)
            print(color + f"\n    [{category.upper()}] {data['unique_count']} unique / {data['count']} total")
            for example in data["examples"][:3]:
                print(Fore.YELLOW + f"      -> {example[:120]}")
        if shown == 0:
            good("\n[+] No hardcoded secrets found in JavaScript files")
        endpoints = report.get("api_endpoints", [])
        if endpoints:
            info(f"\n[+] API endpoints discovered ({len(endpoints)}):")
            for ep in endpoints[:15]:
                print(Fore.CYAN + f"    -> {ep[:160]}")

    def summary_for_meta(self):
        categories = {}
        for cat, items in self.findings.items():
            if items:
                unique = list(dict.fromkeys(i["value"] for i in items))
                categories[cat] = {
                    "count": len(items),
                    "unique": len(unique),
                    "examples": unique[:5],
                    "severity": self.SEVERITY.get(cat, "LOW"),
                }
        return {
            "files_analyzed": len(self.js_files),
            "files": self.js_files[:100],
            "source_maps": self.source_maps,
            "categories": categories,
            "endpoints": self.findings.get("endpoints", []),
        }


# ============================================================
# SUBDOMAIN ENUMERATION
# ============================================================

SUBDOMAIN_WORDS = [
    "www", "mail", "ftp", "webmail", "smtp", "pop", "ns1", "ns2", "cpanel", "whm",
    "autodiscover", "autoconfig", "api", "api2", "api3", "api-dev", "api-staging",
    "api-prod", "apis", "blog", "docs", "dev", "test", "staging", "stage", "prod",
    "production", "admin", "portal", "app", "apps", "secure", "vpn", "cdn", "static",
    "media", "assets", "img", "images", "files", "upload", "uploads", "download",
    "downloads", "support", "status", "dashboard", "accounts", "auth", "auth0",
    "login", "signin", "signup", "register", "sso", "idp", "oauth", "gateway",
    "backend", "db", "database", "sql", "redis", "cache", "monitor", "monitoring",
    "metrics", "logs", "backup", "backups", "archive", "old", "new", "demo",
    "sandbox", "beta", "alpha", "edge", "preview", "web", "site", "server", "cloud",
    "storage", "analytics", "stats", "report", "reports", "jenkins", "git", "gitlab",
    "github", "bitbucket", "jira", "confluence", "wiki", "kb", "knowledge",
    "documentation", "rest", "soap", "graphql", "ws", "socket", "mqtt", "grpc", "ai",
    "ml", "internal", "intranet", "corporate", "hr", "finance", "erp", "crm", "help",
    "helpdesk", "ticket", "tickets", "zoom", "teams", "meet", "calendar", "drive",
    "mail2", "mg", "mtas", "exchange", "owa", "remote", "rdp", "vdi", "citrix",
    "vmware", "vcenter", "esxi", "k8s", "kubernetes", "docker", "registry", "harbor",
    "vault", "consul", "nomad", "argocd", "grafana", "prometheus", "kibana",
    "elastic", "search", "sonar", "nexus", "artifactory", "npm", "pypi", "crates",
    "maven", "repo", "minio", "s3", "objects", "cdn2", "edge2", "waf", "proxy", "lb",
    "loadbalancer", "mx", "mx1", "mx2", "ns3", "ns4",
]

TAKEOVER_SUFFIXES = (
    "github.io", "herokuapp.com", "s3.amazonaws.com", "cloudfront.net",
    "azurewebsites.net", "cloudapp.azure.com", "cloudapp.net", "trafficmanager.net",
    "blob.core.windows.net", "netlify.app", "pages.dev", "web.app", "firebaseapp.com",
    "appspot.com", "digitaloceanspaces.com", "storage.googleapis.com", "surge.sh",
    "readthedocs.io", "fly.dev", "onrender.com",
)

TAKEOVER_FINGERPRINTS = (
    "there isn't a github pages site here",
    "no such app",
    "nosuchbucket",
    "the specified bucket does not exist",
    "error 404 - web app not found",
    "deployment not found",
    "site not found",
    "this site is not configured",
    "project not found",
)


def _passive_source_crtsh(domain):
    hosts = set()
    try:
        r = http_request("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"},
                         timeout=25, max_bytes=8_000_000)
        if r is None or r.status_code != 200:
            return hosts
        data = r.json()
        if not isinstance(data, list):
            return hosts
        for entry in data:
            if not isinstance(entry, dict):
                continue
            for name in str(entry.get("name_value", "")).splitlines():
                name = name.strip().lower().lstrip("*.")
                if name.endswith("." + domain) and name != domain:
                    hosts.add(name)
    except Exception:
        pass
    return hosts


def _passive_source_otx(domain):
    hosts = set()
    try:
        r = http_request(f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
                         timeout=15, max_bytes=4_000_000)
        if r is None or r.status_code != 200:
            return hosts
        data = r.json()
        for entry in data.get("passive_dns", []) or []:
            if not isinstance(entry, dict):
                continue
            host = str(entry.get("hostname", "")).strip().lower()
            if host.endswith("." + domain) and host != domain:
                hosts.add(host)
    except Exception:
        pass
    return hosts


def _passive_source_hackertarget(domain):
    hosts = set()
    try:
        r = http_request(f"https://api.hackertarget.com/hostsearch/?q={domain}",
                         timeout=15, max_bytes=2_000_000)
        if r is None or r.status_code != 200:
            return hosts
        text = body_text(r)
        if "error" in text.lower()[:80] or "API count exceeded" in text:
            return hosts
        for line in text.splitlines():
            host = line.split(",")[0].strip().lower()
            if host.endswith("." + domain) and host != domain and re.match(r"^[a-z0-9_.\-]+$", host):
                hosts.add(host)
    except Exception:
        pass
    return hosts


def _collect_passive_subdomains(domain):
    sources = {
        "crt.sh": _passive_source_crtsh,
        "AlienVault OTX": _passive_source_otx,
        "HackerTarget": _passive_source_hackertarget,
    }
    combined = {}
    with ThreadPoolExecutor(max_workers=3) as executor:
        futures = {executor.submit(fn, domain): name for name, fn in sources.items()}
        for future in as_completed(futures):
            name = futures[future]
            try:
                hosts = future.result()
            except Exception:
                hosts = set()
            good(f"[+] Passive source {name}: {len(hosts)} host(s)")
            for host in hosts:
                combined.setdefault(host, {"sources": set(), "ips": set()})
                combined[host]["sources"].add(name)
    return combined


def _dns_bruteforce(domain, wildcard_ips):
    results = {}

    def check(word):
        host = f"{word}.{domain}"
        ips = resolve_ips(host, timeout=3.5)
        if not ips:
            return None
        if wildcard_ips and set(ips).issubset(wildcard_ips):
            return None
        return host, ips

    workers = max(4, min(30, CFG.threads * 2))
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [executor.submit(check, word) for word in SUBDOMAIN_WORDS]
        for future in as_completed(futures):
            try:
                res = future.result()
            except Exception:
                res = None
            if res:
                host, ips = res
                results.setdefault(host, {"sources": set(), "ips": set()})
                results[host]["sources"].add("DNS brute force")
                results[host]["ips"].update(ips)
    return results


def _check_takeover(host, target, findings):
    target_ips = resolve_ips(target, timeout=3.0)
    if not target_ips:
        record_finding(findings, Finding(
            "subdomain", f"Potential dangling CNAME (subdomain takeover): {host}", "MEDIUM",
            url=f"http://{host}",
            evidence=f"{host} is a CNAME to {target}, which does not resolve to any IP address.",
            remediation="Remove the dangling DNS record or reclaim the resource at the CNAME target.",
            cwe="CWE-16", confidence="Medium"))
        return
    r = http_request(f"http://{host}/", timeout=min(6, CFG.timeout), allow_redirects=True, max_bytes=200_000)
    if r is None:
        return
    text = body_text(r)[:8000].lower()
    for sig in TAKEOVER_FINGERPRINTS:
        if sig in text:
            record_finding(findings, Finding(
                "subdomain", f"Potential subdomain takeover: {host}", "HIGH",
                url=f"http://{host}",
                evidence=f"CNAME {host} -> {target} matched unclaimed-service fingerprint: '{sig}'",
                remediation="Remove the dangling DNS record or claim the resource at the CNAME target.",
                cwe="CWE-16", confidence="Medium"))
            return


def enumerate_subdomains(domain, scan_id, findings):
    print_section("SUBDOMAIN ENUMERATION")
    token = "".join(random.choices(string.ascii_lowercase + string.digits, k=12))
    wildcard_ips = set(resolve_ips(f"webscan-wildcard-{token}.{domain}", timeout=3.5))
    if wildcard_ips:
        warn(f"[!] DNS wildcard detected for *.{domain} -> {', '.join(sorted(wildcard_ips))}; filtering wildcard results")
    else:
        info("[+] No DNS wildcard detected")

    subs = _collect_passive_subdomains(domain)
    if CFG.passive:
        info("[~] Passive mode: skipping DNS brute force")
    else:
        warn(f"[~] DNS brute forcing {len(SUBDOMAIN_WORDS)} common subdomain names...")
        brute = _dns_bruteforce(domain, wildcard_ips)
        good(f"[+] DNS brute force resolved {len(brute)} host(s)")
        for host, data in brute.items():
            entry = subs.setdefault(host, {"sources": set(), "ips": set()})
            entry["sources"].update(data["sources"])
            entry["ips"].update(data["ips"])

    # Resolve passive-only hosts
    unresolved = [host for host, data in subs.items() if not data["ips"]]
    if unresolved:
        def resolver(host):
            return host, resolve_ips(host, timeout=3.0)
        with ThreadPoolExecutor(max_workers=max(4, min(25, CFG.threads))) as executor:
            futures = [executor.submit(resolver, host) for host in unresolved]
            for future in as_completed(futures):
                try:
                    host, ips = future.result()
                except Exception:
                    continue
                if host in subs:
                    subs[host]["ips"].update(ips)

    if scan_id is not None:
        for host in sorted(subs):
            data = subs[host]
            ip_str = ", ".join(sorted(data["ips"]))
            status = "resolved" if data["ips"] else "unresolved"
            try:
                save_subdomain(scan_id, host, ip_str, status)
            except Exception:
                pass

    resolved = [h for h in sorted(subs) if subs[h]["ips"]]
    good(f"[+] Subdomains discovered: {len(subs)} total, {len(resolved)} resolved")
    for host in resolved[:25]:
        info(f"  [+] {host} -> {', '.join(sorted(subs[host]['ips']))}")
    if len(resolved) > 25:
        info(f"  ... and {len(resolved) - 25} more resolved subdomains")

    # Subdomain takeover checks (limited for speed and safety)
    candidates = []
    check_limit = 50
    cname_targets = {}

    def cname_lookup(host):
        try:
            ans = _dns_resolve(host, "CNAME", timeout=2.5)
            return host, str(ans[0].target).rstrip(".")
        except Exception:
            return host, None

    with ThreadPoolExecutor(max_workers=max(4, min(12, CFG.threads))) as executor:
        futures = [executor.submit(cname_lookup, h) for h in resolved[:check_limit]]
        for future in as_completed(futures):
            try:
                host, target = future.result()
            except Exception:
                continue
            if not target:
                continue
            target_l = target.lower()
            if any(target_l.endswith(suf) or target_l == suf for suf in TAKEOVER_SUFFIXES):
                cname_targets[host] = target
                candidates.append((host, target))
    for host, target in candidates[:20]:
        _check_takeover(host, target, findings)
    if not candidates:
        good("[+] No takeover-prone CNAME records identified")
    return sorted(subs)


# ============================================================
# SCAN ORCHESTRATION
# ============================================================

def scan_website(url, full_scan=False):
    url = normalize_url(url)
    if not is_valid_url(url):
        bad("[!] Invalid URL. Provide a valid http:// or https:// URL.")
        return None
    init_db()

    parsed = urlparse(url)
    host = parsed.hostname
    scheme = parsed.scheme
    origin = f"{scheme}://{parsed.netloc}"
    ip_is = is_ip(host)
    base_domain = registrable_domain(host)

    print_section(f"SCANNING: {url}")
    start_time = time.time()
    findings = []

    # Basic resolution
    primary_ip = host if ip_is else get_primary_ip(host)
    if primary_ip:
        good(f"[+] IP Address: {primary_ip}")
    else:
        warn("[!] Could not resolve an IP address for the target host")

    scan_id = save_scan(url, primary_ip or "", "Unknown", "Unknown", "Unknown", "", "", 0)

    # DNS records
    dns_records = {}
    if not ip_is and host not in ("localhost",):
        print_section("DNS RECORDS")
        dns_records = get_dns_records(host, findings)
        if dns_records:
            for record_type, values in dns_records.items():
                shown = ", ".join(str(v) for v in values[:5])
                good(f"[+] {record_type}: {shown}")
        else:
            warn("[!] No DNS records could be retrieved")
        save_meta(scan_id, "dns", dns_records)

    # WHOIS
    if base_domain and not ip_is and host not in ("localhost",):
        whois_info = get_whois_summary(base_domain)
        if whois_info:
            save_meta(scan_id, "whois", whois_info)
            if whois_info.get("registrar"):
                good(f"[+] Registrar: {whois_info['registrar']}")
            if whois_info.get("creation_date"):
                good(f"[+] Creation date: {whois_info['creation_date']}")
            if whois_info.get("expiration_date"):
                good(f"[+] Expiration date: {whois_info['expiration_date']}")

    # Root HTTP response
    resp = http_request(url, allow_redirects=True)
    if resp is None:
        alt_scheme = "https" if scheme == "http" else "http"
        alt_url = f"{alt_scheme}://{parsed.netloc}{parsed.path or '/'}"
        if parsed.query:
            alt_url += "?" + parsed.query
        resp = http_request(alt_url, allow_redirects=True)
        if resp is not None:
            url = alt_url
            parsed = urlparse(url)
            scheme = parsed.scheme
    if resp is None:
        bad(f"[!] Could not connect to {url}")
        update_scan(scan_id, primary_ip or "", "Unknown", "Unknown", "Unknown", "N/A", "Target unreachable", 0)
        save_meta(scan_id, "error", {"message": f"Connection failed for {url}"})
        return scan_id

    final_url = resp.url or url
    final_p = urlparse(final_url)
    scan_host = final_p.hostname or host
    final_origin = f"{final_p.scheme}://{final_p.netloc}"
    html = body_text(resp)
    good(f"[+] HTTP Status: {resp.status_code}")
    if final_url != url:
        good(f"[+] Final URL: {final_url}")
    if resp.headers.get("Server"):
        good(f"[+] Server: {resp.headers.get('Server')}")

    # TLS assessment
    tls_info = {}
    if final_p.scheme == "https":
        print_section("TLS ASSESSMENT")
        tls_port = final_p.port or 443
        tls_info = analyze_tls(scan_host, tls_port, findings, scheme="https")
        if not tls_info.get("error"):
            good(f"[+] TLS: {tls_info.get('version', 'unknown')} | cipher: {tls_info.get('cipher', 'unknown')}")
            if tls_info.get("issuer"):
                good(f"[+] Certificate issuer: {tls_info['issuer'][:120]}")
            if tls_info.get("not_after"):
                days = tls_info.get("days_left")
                good(f"[+] Certificate expires: {tls_info['not_after']}" + (f" ({days} days left)" if days is not None else ""))
        save_meta(scan_id, "tls", tls_info)
    else:
        tls_info = {"skipped": "target is served over HTTP"}
        save_meta(scan_id, "tls", tls_info)

    # HTTP security analysis
    print_section("HTTP SECURITY ANALYSIS")
    analyze_headers(final_url, resp, findings)
    analyze_cookies(resp, findings)
    cors_info = check_cors(final_url, findings)
    methods_info = check_http_methods(final_origin, findings)
    check_https_redirect(url, resp, findings)
    security_headers = {h: resp.headers.get(h) for h in SECURITY_HEADERS}
    http_meta = {
        "url": final_url,
        "status": resp.status_code,
        "server": resp.headers.get("Server", ""),
        "x_powered_by": resp.headers.get("X-Powered-By", ""),
        "content_type": resp.headers.get("Content-Type", ""),
        "body_size": len(resp.content or b""),
        "security_headers": security_headers,
        "cors": cors_info,
        "methods": methods_info,
    }
    save_meta(scan_id, "http", http_meta)
    if not any(f.category in ("headers", "cookies", "cors", "http") for f in findings):
        good("[+] No HTTP header, cookie, CORS or redirect issues detected")

    # Technology and CMS detection
    tech = detect_technologies(final_url, resp, html)
    for category, names in tech.items():
        if category.startswith("_"):
            continue
        for name in names:
            try:
                save_technology(scan_id, category, name)
            except Exception:
                pass
    cms = detect_cms(final_origin, tech, html, findings)
    database = "Unknown"
    users = estimate_users(final_origin, cms) if "WordPress" in cms else "Unknown"
    good(f"[+] Estimated registered users: {users}")

    # Active exposure and admin checks
    baseline = None
    if CFG.passive:
        info("[~] Passive mode enabled: skipping exposure probes, admin discovery, GraphQL and WordPress checks")
    else:
        print_section("EXPOSURE CHECKS")
        baseline = get_soft404_baseline(final_origin)
        run_sensitive_probes(final_origin, baseline, findings)
        print_section("ADMIN PANEL DISCOVERY")
        run_admin_checks(final_origin, baseline, findings)

    # robots.txt / sitemap (passive reconnaissance)
    print_section("ROBOTS / SITEMAP")
    robots = parse_robots(final_origin)
    save_meta(scan_id, "robots", robots)
    if robots.get("robots"):
        disallowed = robots["robots"].get("disallow", [])
        if disallowed:
            info("[~] Disallowed paths in robots.txt:")
            for pth in disallowed[:10]:
                print(Fore.CYAN + f"    -> {pth}")

    # Port scan
    open_ports = "Skipped"
    ports_list = []
    if CFG.passive:
        open_ports = "Skipped (passive mode)"
    elif CFG.skip_ports:
        open_ports = "Skipped (--skip-ports)"
    elif primary_ip:
        open_ports, ports_list = scan_ports(primary_ip)
    save_meta(scan_id, "ports", ports_list)

    # Full scan features
    if full_scan:
        if CFG.skip_js:
            warn("[~] JavaScript reconnaissance skipped (--skip-js)")
        else:
            js_recon = JSRecon(final_url, scan_id, html=html, findings_out=findings, origin=final_origin)
            js_recon.run_full_recon()
            save_meta(scan_id, "javascript", js_recon.summary_for_meta())

        scan_domain = registrable_domain(scan_host)
        if CFG.skip_subdomains:
            warn("[~] Subdomain enumeration skipped (--skip-subdomains)")
        elif scan_domain and not is_ip(scan_host) and scan_host not in ("localhost",):
            discovered_subs = enumerate_subdomains(scan_domain, scan_id, findings)
            save_meta(scan_id, "subdomains_meta", {
                "domain": scan_domain,
                "count": len(discovered_subs),
                "hosts": discovered_subs[:500],
            })
        else:
            warn("[~] Subdomain enumeration skipped: target is an IP/localhost or has no registrable domain")

        if CFG.skip_wayback:
            warn("[~] Wayback Machine lookup skipped (--skip-wayback)")
        elif scan_domain and not is_ip(scan_host) and scan_host not in ("localhost",):
            history = get_historical_data(scan_domain)
            save_meta(scan_id, "wayback", history)

        if not CFG.passive:
            print_section("ADDITIONAL CHECKS")
            check_graphql(final_origin, findings)
            if "WordPress" in cms:
                check_wordpress(final_origin, baseline, findings)
            else:
                info("[~] WordPress-specific checks skipped (WordPress not detected)")

    # Finalize
    unique_findings = list(findings)
    risk = compute_risk(unique_findings)
    persist_findings(scan_id, unique_findings)
    update_scan(scan_id, primary_ip or "", cms, database, str(users), open_ports,
                vulnerability_summary(unique_findings), risk["score"])
    elapsed = time.time() - start_time
    save_meta(scan_id, "summary", {
        "risk_score": risk["score"], "risk_level": risk["level"],
        "severity_counts": risk["counts"], "scan_time_seconds": round(elapsed, 2),
        "full_scan": bool(full_scan), "passive": bool(CFG.passive),
        "url": url, "final_url": final_url, "target_host": scan_host,
        "findings_total": len(unique_findings),
    })

    print_section("RISK ASSESSMENT")
    counts = risk["counts"]
    sev_line = "  ".join(f"{sev}={counts.get(sev, 0)}" for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"))
    info(f"[~] Findings: {sev_line}")
    level_color = {
        "CRITICAL": Fore.RED + Style.BRIGHT, "HIGH": Fore.RED,
        "MEDIUM": Fore.YELLOW, "LOW": Fore.GREEN,
    }.get(risk["level"], Fore.GREEN)
    print(level_color + f"[!] Risk Score: {risk['score']}/100 - {risk['level']} RISK")
    top = sorted(
        [f for f in unique_findings if f.severity != "INFO"],
        key=lambda x: SEVERITY_ORDER.get(x.severity, 9),
    )[:12]
    if top:
        warn("[!] Top findings:")
        for f in top:
            color = SEVERITY_COLORS.get(f.severity, Fore.YELLOW)
            print(color + f"    [{f.severity}] {f.title}" + (f" -> {f.url}" if f.url else ""))
    else:
        good("[+] No significant findings were identified")
    good(f"\n[+] Scan completed in {elapsed:.2f} seconds")
    info(f"[+] Report ID: {scan_id} | Generate report: python webscan.py --scan-id {scan_id}")
    return scan_id


# ============================================================
# REPORT GENERATION
# ============================================================

def _md_cell(value):
    return str(value).replace("|", "\\|").replace("\n", " ")


def render_markdown(report):
    lines = []
    scan = report.get("scan", {})
    summary = report.get("summary", {})
    findings = report.get("findings", [])
    lines.append("# WEBSCAN Security Assessment Report")
    lines.append("")
    lines.append(f"- **Target:** {scan.get('url', '')}")
    lines.append(f"- **Final URL:** {report.get('meta', {}).get('summary', {}).get('final_url', scan.get('url', ''))}")
    lines.append(f"- **Scan ID:** {report.get('scan_id', '')}")
    lines.append(f"- **Scan date:** {scan.get('scan_date', '')}")
    lines.append(f"- **Report generated:** {report.get('generated_at', '')}")
    lines.append(f"- **Tool:** WEBSCAN {report.get('version', VERSION)}")
    lines.append("")
    lines.append("## Executive Summary")
    lines.append("")
    lines.append(f"**Risk score:** {report.get('risk_score', 0)}/100 (**{report.get('risk_level', 'LOW')}**)")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("| --- | --- |")
    by_sev = summary.get("by_severity", {})
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        lines.append(f"| {sev} | {by_sev.get(sev, 0)} |")
    lines.append("")
    lines.append(f"- **IP address:** {scan.get('ip', '')}")
    lines.append(f"- **CMS:** {scan.get('cms', '')}")
    lines.append(f"- **Open ports:** {scan.get('ports', '')}")
    lines.append(f"- **Estimated users:** {scan.get('estimated_users', '')}")
    lines.append("")
    lines.append("## Findings")
    lines.append("")
    if not findings:
        lines.append("No findings were recorded for this scan.")
        lines.append("")
    for idx, f in enumerate(findings, 1):
        lines.append(f"### {idx}. [{f.get('severity')}] {f.get('title')}")
        lines.append("")
        lines.append(f"- **Category:** {f.get('category', '')}")
        lines.append(f"- **Confidence:** {f.get('confidence', '')}")
        if f.get("cwe"):
            lines.append(f"- **CWE:** {f['cwe']}")
        if f.get("url"):
            lines.append(f"- **URL:** {f['url']}")
        lines.append("")
        if f.get("evidence"):
            lines.append("**Evidence:**")
            lines.append("")
            lines.append("```")
            lines.append(str(f["evidence"])[:1500])
            lines.append("```")
            lines.append("")
        if f.get("remediation"):
            lines.append(f"**Remediation:** {f['remediation']}")
            lines.append("")
    tech = report.get("technologies", {})
    lines.append("## Technology Stack")
    lines.append("")
    if tech:
        for category, names in tech.items():
            if names:
                lines.append(f"- **{category}:** {', '.join(names)}")
    else:
        lines.append("No technologies were fingerprinted.")
    lines.append("")
    lines.append("## Discovered Subdomains")
    lines.append("")
    subdomains = report.get("subdomains", [])
    if subdomains:
        lines.append("| Subdomain | IP | Status |")
        lines.append("| --- | --- | --- |")
        for s in subdomains[:300]:
            lines.append(f"| {_md_cell(s.get('subdomain', ''))} | {_md_cell(s.get('ip', ''))} | {_md_cell(s.get('status', ''))} |")
    else:
        lines.append("No subdomains were discovered/stored.")
    lines.append("")
    lines.append("## JavaScript Reconnaissance")
    lines.append("")
    js_meta = report.get("meta", {}).get("javascript", {})
    if js_meta:
        lines.append(f"- **JS files analyzed:** {js_meta.get('files_analyzed', 0)}")
        lines.append(f"- **Source maps exposed:** {len(js_meta.get('source_maps', []))}")
        cats = js_meta.get("categories", {})
        if cats:
            lines.append("")
            lines.append("| Category | Severity | Unique | Total | Examples |")
            lines.append("| --- | --- | --- | --- | --- |")
            for cat, data in cats.items():
                examples = "; ".join(str(x)[:80] for x in data.get("examples", [])[:2])
                lines.append(f"| {_md_cell(cat)} | {_md_cell(data.get('severity', ''))} | {data.get('unique', 0)} | {data.get('count', 0)} | {_md_cell(examples)} |")
    else:
        lines.append("JavaScript reconnaissance was not performed for this scan.")
    lines.append("")
    lines.append("## Reconnaissance Metadata")
    lines.append("")
    meta = report.get("meta", {})
    dns_records = meta.get("dns", {}) or {}
    if dns_records:
        lines.append("### DNS Records")
        lines.append("")
        lines.append("| Type | Values |")
        lines.append("| --- | --- |")
        for rtype, values in dns_records.items():
            vals = ", ".join(str(v) for v in (values or [])[:8])
            lines.append(f"| {_md_cell(rtype)} | {_md_cell(vals)} |")
        lines.append("")
    tls = meta.get("tls", {}) or {}
    if tls and not tls.get("error") and not tls.get("skipped"):
        lines.append("### TLS Certificate")
        lines.append("")
        lines.append(f"- **Protocol:** {tls.get('version', '')}")
        lines.append(f"- **Cipher:** {tls.get('cipher', '')}")
        lines.append(f"- **Subject:** {tls.get('subject', '')}")
        lines.append(f"- **Issuer:** {tls.get('issuer', '')}")
        lines.append(f"- **Valid until:** {tls.get('not_after', '')} ({tls.get('days_left', '?')} days left)")
        lines.append("")
    robots = meta.get("robots", {}) or {}
    if robots.get("robots") or robots.get("sitemap_entries"):
        lines.append("### robots.txt / Sitemap")
        lines.append("")
        rb = robots.get("robots", {}) or {}
        if rb.get("disallow"):
            lines.append(f"- **Disallowed paths:** {', '.join(rb.get('disallow', [])[:20])}")
        if rb.get("sitemaps"):
            lines.append(f"- **Sitemaps:** {', '.join(rb.get('sitemaps', [])[:10])}")
        if robots.get("sitemap_entries"):
            lines.append(f"- **Sitemap URLs sampled:** {len(robots.get('sitemap_entries', []))}")
        lines.append("")
    wayback = meta.get("wayback", []) or []
    if wayback:
        lines.append("### Historical URLs (Wayback Machine)")
        lines.append("")
        for endpoint in wayback[:30]:
            lines.append(f"- {endpoint}")
        lines.append("")
    lines.append("## Disclaimer")
    lines.append("")
    lines.append("This assessment was produced for authorized security testing only. Findings are based on "
                 "non-destructive checks performed at scan time and should be manually validated before remediation "
                 "or disclosure.")
    lines.append("")
    return "\n".join(lines)


def generate_report(scan_id, output=None, fmt="both"):
    init_db()
    conn = db_connect()
    conn.row_factory = sqlite3.Row
    c = conn.cursor()
    c.execute("SELECT id, url, ip, cms, database, estimated_users, scan_date, ports, vulnerabilities, risk_score "
              "FROM scans WHERE id = ?", (scan_id,))
    scan_row = c.fetchone()
    if scan_row is None:
        bad(f"[!] Scan ID {scan_id} not found")
        conn.close()
        return None
    scan = dict(scan_row)
    c.execute("SELECT category, title, severity, confidence, url, evidence, remediation, cwe "
              "FROM findings WHERE scan_id = ?", (scan_id,))
    findings = [dict(r) for r in c.fetchall()]
    findings.sort(key=lambda x: (SEVERITY_ORDER.get(x.get("severity", "INFO"), 9), x.get("category", ""), x.get("title", "")))

    c.execute("SELECT js_url, finding_type, finding_value, severity FROM js_findings WHERE scan_id = ?", (scan_id,))
    js_rows = [dict(r) for r in c.fetchall()]
    js_findings = [
        {"js_url": r["js_url"], "type": r["finding_type"], "value": r["finding_value"], "severity": r["severity"]}
        for r in js_rows
    ]
    c.execute("SELECT subdomain, ip, status FROM subdomains WHERE scan_id = ?", (scan_id,))
    subdomains = [dict(r) for r in c.fetchall()]
    c.execute("SELECT category, tech_name FROM technologies WHERE scan_id = ?", (scan_id,))
    technologies = {}
    for r in c.fetchall():
        technologies.setdefault(r["category"], [])
        if r["tech_name"] not in technologies[r["category"]]:
            technologies[r["category"]].append(r["tech_name"])
    for cat in technologies:
        technologies[cat] = sorted(technologies[cat])
    c.execute("SELECT key, value FROM scan_meta WHERE scan_id = ?", (scan_id,))
    meta = {}
    for r in c.fetchall():
        try:
            meta[r["key"]] = json.loads(r["value"])
        except Exception:
            meta[r["key"]] = r["value"]
    conn.close()

    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for f in findings:
        sev = f.get("severity", "INFO")
        counts[sev] = counts.get(sev, 0) + 1
    risk_score = scan.get("risk_score") or 0
    report = {
        "tool": "WEBSCAN",
        "version": VERSION,
        "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "scan_id": scan_id,
        "url": scan["url"],
        "ip": scan["ip"],
        "cms": scan["cms"],
        "database": scan["database"],
        "estimated_users": scan["estimated_users"],
        "scan_date": scan["scan_date"],
        "open_ports": scan["ports"],
        "vulnerabilities": scan["vulnerabilities"],
        "risk_score": risk_score,
        "risk_level": risk_level_for_score(risk_score),
        "summary": {"total_findings": len(findings), "by_severity": counts},
        "scan": {
            "id": scan["id"], "url": scan["url"], "ip": scan["ip"], "cms": scan["cms"],
            "database": scan["database"], "estimated_users": scan["estimated_users"],
            "scan_date": scan["scan_date"], "ports": scan["ports"],
            "vulnerabilities": scan["vulnerabilities"], "risk_score": risk_score,
        },
        "findings": findings,
        "technologies": technologies,
        "subdomains": subdomains,
        "js_findings": js_findings,
        "meta": meta,
    }

    if output:
        prefix = output
        low = prefix.lower()
        if low.endswith(".json"):
            prefix = prefix[:-5]
        elif low.endswith(".md"):
            prefix = prefix[:-3]
    else:
        prefix = f"scan_report_{scan_id}_{int(time.time())}"

    written = []
    if fmt in ("json", "both"):
        path = prefix + ".json"
        parent = os.path.dirname(os.path.abspath(path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, default=str, ensure_ascii=False)
        written.append(path)
    if fmt in ("md", "both"):
        path = prefix + ".md"
        parent = os.path.dirname(os.path.abspath(path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(render_markdown(report))
        written.append(path)
    for path in written:
        good(f"[+] Report saved: {path}")
    return report


def view_scan_history():
    init_db()
    conn = db_connect()
    conn.row_factory = sqlite3.Row
    try:
        c = conn.cursor()
        c.execute("SELECT id, url, scan_date, risk_score FROM scans ORDER BY id DESC LIMIT 10")
        scans = c.fetchall()
    finally:
        conn.close()
    if not scans:
        warn("[!] No scan history found")
        return
    print_section("RECENT SCANS")
    for scan in scans:
        score = scan["risk_score"] or 0
        level = risk_level_for_score(score)
        color = {"CRITICAL": Fore.RED, "HIGH": Fore.RED, "MEDIUM": Fore.YELLOW, "LOW": Fore.GREEN}.get(level, Fore.WHITE)
        print(Fore.WHITE + f"\n[ID: {scan['id']}] {scan['url']}")
        print(Fore.CYAN + f"    Date: {scan['scan_date']}")
        print(color + f"    Risk: {score}/100 ({level})")


# ============================================================
# INTERACTIVE MODE
# ============================================================

def interactive_mode():
    while True:
        print(Fore.CYAN + "\n" + "=" * 50)
        print(Fore.CYAN + f" WEBSCAN v{VERSION} MENU")
        print(Fore.CYAN + "=" * 50)
        print(Fore.CYAN + "1. Quick Scan (recon, headers, exposure and admin checks)")
        print(Fore.CYAN + "2. Full Scan (adds JS recon, subdomains, history, GraphQL/WP)")
        print(Fore.CYAN + "3. View Scan History")
        print(Fore.CYAN + "4. Generate Report from Scan ID")
        print(Fore.CYAN + "5. Exit")
        try:
            choice = input(Fore.YELLOW + "\n[?] Select option (1-5): ").strip()
        except EOFError:
            print()
            break
        if choice in ("1", "2"):
            url = input(Fore.YELLOW + "[?] Enter URL to scan: ").strip()
            try:
                confirm = input(Fore.YELLOW + "[?] Confirm you are authorized to test this target (yes/no): ").strip().lower()
            except EOFError:
                confirm = "no"
            if confirm not in ("y", "yes"):
                warn("[!] Authorization not confirmed. Scan cancelled.")
                continue
            scan_website(url, full_scan=(choice == "2"))
        elif choice == "3":
            view_scan_history()
        elif choice == "4":
            try:
                scan_id = int(input(Fore.YELLOW + "[?] Enter Scan ID: ").strip())
            except (ValueError, EOFError):
                bad("[!] Invalid Scan ID")
                continue
            generate_report(scan_id)
        elif choice == "5":
            warn("[+] Exiting WEBSCAN. Goodbye!")
            sys.exit(0)
        else:
            bad("[!] Invalid choice. Please try again.")


# ============================================================
# CLI
# ============================================================

def build_parser():
    parser = argparse.ArgumentParser(
        prog="webscan.py",
        description="WEBSCAN - Advanced Website Security Scanner (authorized testing only)",
    )
    parser.add_argument("-u", "--url", help="URL to scan (http:// or https://; scheme auto-added if missing)")
    parser.add_argument("-f", "--full", action="store_true",
                        help="Full assessment (JS recon, subdomain enumeration, historical URLs, extra checks)")
    parser.add_argument("-s", "--scan-id", type=int, help="Generate a report for a stored scan ID")
    parser.add_argument("--history", action="store_true", help="View recent scan history")
    parser.add_argument("--format", choices=["json", "md", "both"], default="both",
                        help="Report format for --scan-id (default: both)")
    parser.add_argument("-o", "--output", help="Output path/prefix for generated report")
    parser.add_argument("--passive", action="store_true",
                        help="Passive reconnaissance only (skip port scan, DNS brute force, file/admin probing)")
    parser.add_argument("--skip-ports", action="store_true", help="Skip port scanning")
    parser.add_argument("--skip-subdomains", action="store_true", help="Skip subdomain enumeration in full mode")
    parser.add_argument("--skip-wayback", action="store_true", help="Skip Wayback Machine lookup in full mode")
    parser.add_argument("--skip-js", action="store_true", help="Skip JavaScript reconnaissance in full mode")
    parser.add_argument("--ports", default=DEFAULT_PORTS, help="Comma-separated TCP ports to scan")
    parser.add_argument("--threads", type=int, default=15, help="Worker threads (default: 15)")
    parser.add_argument("--timeout", type=float, default=10.0, help="HTTP timeout in seconds (default: 10)")
    parser.add_argument("--no-color", action="store_true", help="Disable colored output")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    return parser


def apply_args(args):
    CFG.timeout = max(1.0, float(args.timeout))
    CFG.threads = max(1, min(100, int(args.threads)))
    CFG.passive = bool(args.passive)
    CFG.skip_ports = bool(args.skip_ports)
    CFG.skip_subdomains = bool(args.skip_subdomains)
    CFG.skip_wayback = bool(args.skip_wayback)
    CFG.skip_js = bool(args.skip_js)
    CFG.ports = args.ports
    CFG.color = not args.no_color


def main():
    parser = build_parser()
    args = parser.parse_args()
    apply_args(args)
    colorama_init(autoreset=True, strip=(args.no_color or not sys.stdout.isatty()))
    init_db()
    banner()
    if args.url:
        scan_website(args.url, full_scan=args.full)
    elif args.scan_id is not None:
        generate_report(args.scan_id, output=args.output, fmt=args.format)
    elif args.history:
        view_scan_history()
    else:
        interactive_mode()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        bad("\n[!] Scan interrupted by user")
        sys.exit(1)
    except Exception as exc:
        bad(f"\n[!] Unexpected error: {exc}")
        sys.exit(1)
