import sys
import ssl
import re
import socket
import time
import random
import argparse
import logging
from config.config import *
from functools import wraps
from pathlib import Path
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable, Dict, List, Optional, Tuple

import pandas as pd
from cryptography import x509
from cryptography.hazmat.backends import default_backend

try:
    import httpx
    HTTPX_AVAILABLE = True
except ImportError:
    HTTPX_AVAILABLE = False
    httpx = None  # type: ignore

try:
    import dns.resolver
    DNS_AVAILABLE = True
except ImportError:
    DNS_AVAILABLE = False

try:
    import shodan as shodan_lib
    SHODAN_AVAILABLE = True
except ImportError:
    SHODAN_AVAILABLE = False

try:
    from playwright.sync_api import sync_playwright, Browser, Playwright
    PLAYWRIGHT_AVAILABLE = True
except ImportError:
    PLAYWRIGHT_AVAILABLE = False


# Logging

logger    = logging.getLogger("easm_p2")
logger.setLevel(logging.INFO)
_log_fmt  = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
_console  = logging.StreamHandler()
_console.setFormatter(_log_fmt)
logger.addHandler(_console)


# Retry decorator

# Exceptions that represent definitive answers — no point retrying these
_NO_RETRY_EXCEPTIONS = (
    ConnectionRefusedError,
    FileNotFoundError,
    PermissionError,
)


def retry(max_attempts: int = 3, base_delay: float = 0.4,
          backoff: float = 2.0, jitter: bool = True):
    """Decorator that retries a function on failure using exponential backoff
    with optional jitter. Skips retry entirely for exceptions that represent
    definitive answers (e.g. port closed, permission denied)."""
    def deco(fn: Callable) -> Callable:
        @wraps(fn)
        def wrapper(*args, **kwargs):
            for attempt in range(max_attempts):
                try:
                    return fn(*args, **kwargs)
                except _NO_RETRY_EXCEPTIONS:
                    raise
                except Exception as e:
                    if attempt == max_attempts - 1:
                        logger.debug(f"Retries exhausted for {fn.__name__}: {e}")
                        raise
                    delay = base_delay * (backoff ** attempt)
                    if jitter:
                        delay *= 1 + random.uniform(-0.3, 0.3)
                    logger.debug(f"{fn.__name__} attempt {attempt+1} failed → "
                                 f"retry in {delay:.2f}s ({e})")
                    time.sleep(delay)
        return wrapper
    return deco


# DNS resolution

_DNS_CACHE: Dict[str, List[str]] = {}


def resolve_host(domain: str) -> List[str]:
    """Resolve a domain to IPv4 addresses exactly once per run, caching the
    result so subsequent calls skip the DNS round trip entirely."""
    domain = domain.strip()
    if not domain:
        return []
    if domain in _DNS_CACHE:
        return _DNS_CACHE[domain]
    try:
        infos = socket.getaddrinfo(domain, None, family=socket.AF_INET)
        ips   = sorted({item[4][0] for item in infos})
        _DNS_CACHE[domain] = ips
        return ips
    except Exception as e:
        logger.debug(f"DNS resolve failed for {domain}: {e}")
        _DNS_CACHE[domain] = []
        return []


def get_first_ip(domain: str) -> str:
    """Return the first resolved IPv4 address for a domain, or an empty
    string if resolution fails."""
    ips = resolve_host(domain)
    return ips[0] if ips else ""


# HTTP client

_HTTP_CLIENT: Optional[Any] = None


def get_http_client() -> Any:
    """Lazy-initialise and return a shared httpx.Client with connection pooling,
    HTTP/2 support, and TLS verification disabled for internal asset scanning."""
    global _HTTP_CLIENT
    if _HTTP_CLIENT is None:
        _HTTP_CLIENT = httpx.Client(
            verify=False,
            timeout=httpx.Timeout(HTTP_TIMEOUT, connect=CONNECT_TIMEOUT),
            headers={"User-Agent": USER_AGENT},
            http2=True,
            follow_redirects=True,
            limits=httpx.Limits(max_connections=100,
                                max_keepalive_connections=20),
        )
    return _HTTP_CLIENT


@retry(max_attempts=3)
def http_get_url(url: str) -> Optional[Dict]:
    """Perform a GET request via the shared connection pool and return a
    structured dict containing status, headers, body, cookies, server banner,
    and page title. Raises on final retry failure."""
    client  = get_http_client()
    r       = client.get(url)
    body    = r.text[:16_000] if r.text else ""
    hdrs    = {k.lower(): v for k, v in r.headers.items()}
    cookies = {}
    try:
        cookies = {c.name: c.value for c in r.cookies.jar}
    except Exception:
        pass
    title = ""
    m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    if m:
        title = m.group(1).strip()[:120]
    return {
        "url":     str(r.url),
        "status":  r.status_code,
        "headers": hdrs,
        "body":    body,
        "cookies": cookies,
        "server":  hdrs.get("server", ""),
        "title":   title,
    }


# Port probing

def probe_port(ip: str, port: int) -> bool:
    """Attempt a raw TCP connect to a pre-resolved IP and port. Returns True
    if the port is open. ConnectionRefusedError is treated as a definitive
    closed signal and returns False immediately without retrying."""
    try:
        with socket.create_connection((ip, port), timeout=CONNECT_TIMEOUT):
            return True
    except ConnectionRefusedError:
        return False
    except Exception:
        return False


def probe_all_ports(domain: str, is_high_risk: bool,
                    jitter_min: float, jitter_max: float) -> Dict:
    """Probe all standard ports against a domain, expanding to the full deep
    port list for high-risk domains. Applies random jitter between each probe
    to reduce noise. For open ports that serve HTTP, follows up with a GET
    request to collect response metadata."""
    ports = list(STANDARD_PORTS)
    if is_high_risk:
        ports += [p for p in DEEP_PORTS if p not in ports]

    ips = resolve_host(domain)
    if not ips:
        return {"open_ports": [], "http_responses": {}, "any_200": False}
    ip = ips[0]

    open_ports, http_responses = [], {}

    http_probe_ports = {
        80, 443, 8080, 8443, 8888, 9000, 9443, 4443,
        8090, 7990, 3000, 9090, 5601, 15672, 8161, 4848, 6443
    }

    for port in ports:
        time.sleep(random.uniform(jitter_min, jitter_max))
        if probe_port(ip, port):
            open_ports.append(port)
            if port in http_probe_ports:
                scheme = "https" if port in (443, 8443, 9443, 4443) else "http"
                url    = (f"{scheme}://{domain}"
                          if port in (80, 443)
                          else f"{scheme}://{domain}:{port}")
                try:
                    resp = http_get_url(url)
                    if resp:
                        http_responses[port] = resp
                except Exception as e:
                    logger.debug(f"HTTP probe failed {url}: {e}")

    any_200 = any(v.get("status", 0) in range(200, 300)
                  for v in http_responses.values())
    return {"open_ports": open_ports, "http_responses": http_responses,
            "any_200": any_200}


# TLS inspection

@retry(max_attempts=2)
def inspect_tls(domain: str, port: int = 443) -> Dict:
    """Perform a TLS handshake using SNI and extract certificate details
    including CN, issuer, expiry, SANs, and self-signed status. Uses
    CERT_NONE so expired or self-signed certs are retrieved rather than
    rejected. Compatible with both old and new versions of the cryptography
    library."""
    result = {
        "ok": False, "cn": "", "issuer": "", "not_after": "",
        "days_left": None, "expired": False, "self_signed": False,
        "sans": [], "san_reveals_internal": False, "error": "",
    }
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode    = ssl.CERT_NONE

        with socket.create_connection((domain, port),
                                      timeout=CONNECT_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                der = ssock.getpeercert(binary_form=True)

        cert = x509.load_der_x509_certificate(der, default_backend())

        try:
            attrs = cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
            result["cn"] = attrs[0].value if attrs else ""
        except Exception:
            result["cn"] = ""

        try:
            attrs = cert.issuer.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
            result["issuer"] = attrs[0].value if attrs else ""
        except Exception:
            result["issuer"] = ""

        result["self_signed"] = bool(
            result["cn"] and result["issuer"]
            and result["cn"] == result["issuer"]
        )

        try:
            not_after = getattr(cert, "not_valid_after_utc", None)
            if not_after is None:
                not_after = cert.not_valid_after
                if not_after.tzinfo is None:
                    not_after = not_after.replace(tzinfo=timezone.utc)
            result["not_after"] = not_after.strftime("%Y-%m-%d")
            days_left = (not_after - datetime.now(timezone.utc)).days
            result["days_left"] = days_left
            result["expired"]   = days_left < 0
        except Exception:
            pass

        try:
            san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            sans = san_ext.value.get_values_for_type(x509.DNSName)
            result["sans"] = list(sans)
            internal_flags = [
                "internal", "corp", "local", "intranet", "svc.cluster",
                "mgt.", ".mgt", "pvwa", "conjur", "cyberark", "ise.",
            ]
            result["san_reveals_internal"] = any(
                ind in s.lower() for s in sans for ind in internal_flags
            )
        except Exception:
            pass

        result["ok"] = True

    except Exception as e:
        result["error"] = str(e)

    return result


# Technology and header fingerprinting

def fingerprint_tech(http_responses: Dict) -> Dict:
    """Scan all collected HTTP responses for technology indicators using body
    content, response headers, and cookie names. Also detects common JS
    libraries from script src attributes and the meta generator tag."""
    detected, cookie_tech, js_libs = [], [], []
    meta_gen = ""

    for _port, resp_data in http_responses.items():
        body    = resp_data.get("body", "") or ""
        b_lower = body.lower()
        headers = resp_data.get("headers", {})
        cookies = resp_data.get("cookies", {})

        m = re.search(
            r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)',
            body, re.I)
        if m and not meta_gen:
            meta_gen = m.group(1).strip()

        for ref in re.findall(r'src=["\']([^"\']+\.js[^"\']*)["\']', body, re.I)[:30]:
            rl = ref.lower()
            for lib in ["React", "Angular", "Vue.js", "jQuery", "Bootstrap"]:
                if lib.lower().replace(".", "") in rl and lib not in js_libs:
                    js_libs.append(lib)

        for tech_name, sigs in BODY_SIGNATURES:
            if any(s.lower() in b_lower for s in sigs):
                if tech_name not in detected:
                    detected.append(tech_name)

        for th in ["x-jenkins", "x-hudson", "x-confluence-request-time",
                   "x-arequestid", "x-drupal-cache"]:
            if th in headers and headers[th]:
                label = th.replace("x-", "").replace("-", " ").title()
                if label not in detected:
                    detected.append(label)

        for tech, cnames in COOKIE_SIGNATURES.items():
            if any(cn.lower() in k.lower()
                   for cn in cnames for k in cookies.keys()):
                if tech not in cookie_tech:
                    cookie_tech.append(tech)

    return {
        "detected_tech":  detected,
        "cookie_tech":    cookie_tech,
        "js_libs":        js_libs,
        "meta_generator": meta_gen,
    }


def analyse_headers(headers: dict) -> Dict:
    """Check a response's headers for missing security headers, verbose server
    banners, and framework disclosure via X-Powered-By. Returns a dict
    summarising the findings for use in risk scoring and output."""
    h = {k.lower(): v for k, v in headers.items()}
    return {
        "missing_security_headers": [hdr for hdr in SECURITY_HEADERS if hdr not in h],
        "server_banner":            h.get("server", ""),
        "server_banner_verbose":    bool(
            h.get("server", "") and any(c.isdigit() for c in h.get("server", ""))),
        "powered_by":               h.get("x-powered-by", ""),
        "hsts":                     h.get("strict-transport-security", ""),
        "csp":                      (h.get("content-security-policy") or "")[:150],
    }


# Subdomain takeover

def check_takeover(domain: str) -> Dict:
    """Resolve the CNAME chain for a domain and check the final target against
    33 known provider fingerprints. For providers that require it, confirms the
    takeover by fetching the page and matching a body fragment. Works on both
    live and dead domains."""
    result = {
        "cname_chain": "", "takeover_risk": False,
        "takeover_provider": "", "takeover_evidence": "",
    }
    if not DNS_AVAILABLE:
        return result

    cnames = []
    try:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = DNS_TIMEOUT
        for r in resolver.resolve(domain, "CNAME"):
            cnames.append(str(r.target).rstrip(".").lower())
    except Exception:
        pass

    if not cnames:
        return result

    result["cname_chain"] = ";".join(cnames)
    final = cnames[-1]

    for cname_pat, body_frag, provider in TAKEOVER_FINGERPRINTS:
        if cname_pat not in final:
            continue
        if not body_frag:
            result.update({
                "takeover_risk":     True,
                "takeover_provider": provider,
                "takeover_evidence": f"CNAME→{final}",
            })
            return result
        try:
            resp = http_get_url(f"https://{domain}")
            body = (resp.get("body") or "") if resp else ""
            if body_frag.lower() in body[:4000].lower():
                result.update({
                    "takeover_risk":     True,
                    "takeover_provider": provider,
                    "takeover_evidence": f"CNAME→{final} + '{body_frag[:60]}'",
                })
            else:
                result.update({
                    "takeover_risk":     True,
                    "takeover_provider": provider,
                    "takeover_evidence": f"CNAME→{final} (body mismatch/unconfirmed)",
                })
        except Exception:
            result.update({
                "takeover_risk":     True,
                "takeover_provider": provider,
                "takeover_evidence": f"CNAME→{final} (HTTP check failed)",
            })
        return result

    return result


# Passive recon

def passive_subdomains(root_domain: str, existing: set) -> Dict:
    """Query HackerTarget and the Wayback CDX API for known subdomains of a
    root domain. Deduplicates results against the existing subdomain set from
    Phase 1. No packets are sent to the target — all queries go to third-party
    data sources."""
    found  = set()
    client = get_http_client()

    try:
        r = client.get(f"https://api.hackertarget.com/hostsearch/?q={root_domain}",
                       timeout=10)
        if r.status_code == 200 and "error" not in (r.text or "")[:50].lower():
            for line in r.text.splitlines():
                sub = line.split(",")[0].strip().lower()
                if sub and root_domain in sub:
                    found.add(sub)
    except Exception:
        pass

    try:
        r = client.get(
            f"https://web.archive.org/cdx/search/cdx"
            f"?url=*.{root_domain}&output=text&fl=original&collapse=urlkey&limit=500",
            timeout=12)
        if r.status_code == 200:
            for line in r.text.splitlines():
                try:
                    parsed = line.split("/")[0].split("//")[-1].lower()
                    parsed = parsed.split(":")[0].strip()
                    if root_domain in parsed and "." in parsed:
                        found.add(parsed)
                except Exception:
                    pass
    except Exception:
        pass

    new_subs = found - existing - {root_domain}
    return {"new_subs_count": len(new_subs), "new_subs": ";".join(sorted(new_subs))}


def shodan_lookup(ip: str, api_key: str) -> Dict:
    """Query Shodan's index for a pre-resolved IP address and return open ports,
    known CVEs, service banners, and organisation name. Completely passive —
    no packets are sent to the target."""
    if not SHODAN_AVAILABLE or not api_key or not ip:
        return {}
    try:
        api  = shodan_lib.Shodan(api_key)
        host = api.host(ip)
        vulns = (list(host["vulns"].keys())
                 if isinstance(host.get("vulns"), dict)
                 else list(host.get("vulns", [])))
        banners = [
            f":{i.get('port')} {i.get('data','')[:150].strip()}"
            for i in host.get("data", []) if i.get("data", "").strip()
        ]
        return {
            "shodan_ports":   ";".join(str(p) for p in host.get("ports", [])),
            "shodan_vulns":   ";".join(vulns),
            "shodan_banners": " | ".join(banners[:5]),
            "shodan_org":     host.get("org", ""),
        }
    except Exception as e:
        return {"shodan_error": str(e)}


# Risk scoring

def risk_score(domain: str, findings: Dict) -> Tuple[int, str, List[str]]:
    """Calculate a risk score (0–100) for a domain based on its findings.
    Applies weighted scoring across port exposure, TLS issues, header gaps,
    technology fingerprints, takeover risk, and domain name keywords. Returns
    the numeric score, a tier label (CRITICAL/HIGH/MEDIUM/LOW/INFO), and a
    list of reason strings explaining the score."""
    score, reasons = 0, []
    d = domain.lower()

    for pat in CRITICAL_PATTERNS:
        if pat in d:
            score += RISK_WEIGHTS["critical_pattern_match"]
            reasons.append(f"CRITICAL_PATTERN:{pat}")
            break

    for kw in HIGH_RISK_KEYWORDS:
        if kw in d:
            score += RISK_WEIGHTS["high_risk_keyword"]
            reasons.append(f"HIGH_RISK_KW:{kw}")
            break

    for p in findings.get("open_ports", []):
        if p in DB_PORTS:
            score += RISK_WEIGHTS["db_port_open"]
            reasons.append(f"DB_PORT_OPEN:{p}")
        elif p in INFRA_PORTS:
            score += RISK_WEIGHTS["ssh_ftp_open"]
            reasons.append(f"INFRA_PORT:{p}")
        elif p in SENSITIVE_PORTS:
            score += RISK_WEIGHTS["port_open_sensitive"]
            reasons.append(f"SENSITIVE_PORT:{p}")
        elif p not in (80, 443):
            score += RISK_WEIGHTS["port_open_nonstandard"]
            reasons.append(f"NONSTANDARD_PORT:{p}")

    if findings.get("any_200") and any(kw in d for kw in HIGH_RISK_KEYWORDS):
        score += RISK_WEIGHTS["http_200_on_sensitive"]
        reasons.append("HTTP_200_SENSITIVE_DOMAIN")

    tls = findings.get("tls", {})
    if tls.get("expired"):
        score += RISK_WEIGHTS["cert_expired"]
        reasons.append("CERT_EXPIRED")
    elif tls.get("days_left") is not None:
        days = tls["days_left"]
        if days < 30:
            score += RISK_WEIGHTS["cert_expiring_30d"]
            reasons.append(f"CERT_EXPIRING_{days}d")
        elif days < 90:
            score += RISK_WEIGHTS["cert_expiring_90d"]
            reasons.append(f"CERT_EXPIRING_{days}d")
    if tls.get("self_signed"):
        score += RISK_WEIGHTS["cert_self_signed"]
        reasons.append("CERT_SELF_SIGNED")
    if tls.get("san_reveals_internal"):
        score += RISK_WEIGHTS["tls_san_reveals_hostname"]
        reasons.append("TLS_SAN_INTERNAL_HOSTNAME")
    if findings.get("ssl_error"):
        score += RISK_WEIGHTS["ssl_error"]
        reasons.append("SSL_ERROR")

    for hdr, key in [
        ("strict-transport-security", "no_hsts"),
        ("content-security-policy",   "no_csp"),
        ("x-frame-options",           "no_x_frame"),
    ]:
        if hdr in findings.get("missing_security_headers", []):
            score += RISK_WEIGHTS[key]
            reasons.append(key.upper())

    if findings.get("server_banner_verbose"):
        score += RISK_WEIGHTS["server_banner_verbose"]
        reasons.append(f"VERBOSE_BANNER:{findings.get('server_banner','')}")
    if findings.get("powered_by"):
        score += RISK_WEIGHTS["powered_by_exposed"]
        reasons.append(f"POWERED_BY:{findings['powered_by']}")

    for tech in findings.get("detected_tech", []):
        if tech in CRITICAL_TECH:
            score += RISK_WEIGHTS["tech_fingerprint_critical"]
            reasons.append(f"CRITICAL_TECH:{tech}")
            break

    if findings.get("takeover_risk"):
        score += RISK_WEIGHTS["subdomain_takeover_risk"]
        reasons.append(f"TAKEOVER_RISK:{findings.get('takeover_provider','')}")

    if findings.get("new_subdomains_count", 0) > 0:
        score += RISK_WEIGHTS["new_subdomain_discovered"]
        reasons.append(f"NEW_SUBS:{findings['new_subdomains_count']}")

    if findings.get("phase1_type") == "http_timeout":
        score += RISK_WEIGHTS["phase1_dns_ok_http_timeout"]
        reasons.append("P1_TIMEOUT_BUT_ALIVE")
    if findings.get("phase1_type") == "http_ssl_error":
        score += RISK_WEIGHTS["phase1_ssl_error"]
        reasons.append("P1_SSL_ERROR")

    score = min(score, 100)
    if   score >= 70: tier = "CRITICAL"
    elif score >= 50: tier = "HIGH"
    elif score >= 30: tier = "MEDIUM"
    elif score >= 15: tier = "LOW"
    else:             tier = "INFO"

    return score, tier, reasons


# Screenshots

_PW_CONTEXT: Optional[Any] = None
_PW_BROWSER: Optional[Any] = None


def init_playwright() -> Optional[Any]:
    """Start Playwright and launch a headless Chromium browser. Both the
    Playwright context and the browser object are stored as module-level
    variables so neither is garbage-collected during the run. Returns the
    browser object, or None if Playwright is not installed."""
    global _PW_CONTEXT, _PW_BROWSER
    if not PLAYWRIGHT_AVAILABLE:
        return None
    if _PW_BROWSER is not None:
        return _PW_BROWSER
    try:
        _PW_CONTEXT = sync_playwright().start()
        _PW_BROWSER = _PW_CONTEXT.chromium.launch(headless=True)
        return _PW_BROWSER
    except Exception as e:
        logger.warning(f"Playwright init failed: {e}")
        _PW_CONTEXT = None
        _PW_BROWSER = None
        return None


def close_playwright():
    """Gracefully shut down the shared Playwright browser and context,
    ignoring any errors during teardown."""
    global _PW_CONTEXT, _PW_BROWSER
    for obj in (_PW_BROWSER, _PW_CONTEXT):
        if obj is not None:
            try:
                obj.stop() if hasattr(obj, "stop") else obj.close()
            except Exception:
                pass
    _PW_BROWSER = None
    _PW_CONTEXT = None


def take_screenshot(domain: str, url: str, out_dir: Path) -> Optional[str]:
    """Open a new page in the shared browser, navigate to the URL, capture a
    viewport screenshot, and close the page. Returns the PNG filename on
    success or None on failure. The page variable is initialised to None
    before the try block so the finally clause can safely close it even if
    page creation itself failed."""
    browser = _PW_BROWSER
    if browser is None:
        return None
    safe = re.sub(r"[^\w\-.]", "_", domain)[:80]
    png  = out_dir / f"{safe}.png"
    page = None
    try:
        page = browser.new_page(user_agent=USER_AGENT,
                                ignore_https_errors=True)
        page.goto(url, timeout=SCREENSHOT_TIMEOUT,
                  wait_until="domcontentloaded")
        page.screenshot(path=str(png), full_page=False)
        return png.name
    except Exception as e:
        logger.debug(f"Screenshot failed for {url}: {e}")
        return None
    finally:
        if page is not None:
            try:
                page.close()
            except Exception:
                pass


def build_html_gallery(records: List[Dict], out_dir: Path) -> Path:
    """Generate a dark-themed responsive HTML gallery of all scanned domains
    sorted by risk tier. Each card shows the tier, score, domain name, risk
    reasons, and either a screenshot or a placeholder if screenshots are
    disabled. Always writes gallery.html regardless of whether screenshots
    exist."""
    tier_colors = {
        "CRITICAL": "#e53e3e", "HIGH": "#dd6b20",
        "MEDIUM":   "#d69e2e", "LOW":  "#38a169", "INFO": "#718096",
    }
    tier_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    sorted_recs = sorted(records,
                         key=lambda x: tier_order.get(x.get("tier", "INFO"), 9))

    cards = []
    for r in sorted_recs:
        domain  = r["domain"]
        url     = r.get("url", f"https://{domain}")
        tier    = r.get("tier", "INFO")
        score   = r.get("score", 0)
        reasons = (r.get("reasons") or "")[:130]
        png     = r.get("png", "")
        color   = tier_colors.get(tier, "#718096")
        media   = (
            f'<img src="{png}" alt="{domain}" style="width:100%;border-radius:4px;">'
            if png else
            '<div style="background:#1a202c;height:160px;display:flex;'
            'align-items:center;justify-content:center;border-radius:4px;'
            'font-size:12px;color:#a0aec0;text-align:center;">'
            'No screenshot<br><small>add --screenshots + playwright install chromium</small>'
            '</div>'
        )
        cards.append(f"""
        <div style="background:#2d3748;border-radius:8px;overflow:hidden;
                    border:2px solid {color};margin-bottom:16px;break-inside:avoid;">
          <div style="background:{color};padding:6px 12px;display:flex;
                      justify-content:space-between;align-items:center;">
            <span style="font-weight:bold;color:white;font-size:13px;">
              {tier} — Score {score}</span>
            <a href="{url}" target="_blank" style="color:white;font-size:12px;">↗</a>
          </div>
          <div style="padding:8px 12px;">
            <div style="color:#e2e8f0;font-size:13px;font-weight:600;
                        word-break:break-all;">{domain}</div>
            <div style="color:#a0aec0;font-size:11px;margin-top:4px;">{reasons}</div>
          </div>
          <div style="padding:0 8px 8px;">{media}</div>
        </div>""")

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>EASM Phase 2 v4 — Visual Triage Gallery</title>
  <style>
    body  {{ font-family:-apple-system,sans-serif; background:#1a202c;
             color:#e2e8f0; margin:0; padding:20px; }}
    h1    {{ color:#e2e8f0; font-size:20px; margin-bottom:4px; }}
    p     {{ color:#a0aec0; font-size:13px; margin-bottom:20px; }}
    .grid {{ columns:3; column-gap:16px; }}
    @media(max-width:900px){{ .grid{{ columns:2; }} }}
    @media(max-width:600px){{ .grid{{ columns:1; }} }}
  </style>
</head>
<body>
  <h1>🔍 EASM Phase 2 v4 — Visual Triage Gallery</h1>
  <p>Generated {datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")} —
     {len(sorted_recs)} domains |
     {'Playwright screenshots enabled' if PLAYWRIGHT_AVAILABLE
      else 'Install playwright for live screenshots'}</p>
  <div class="grid">{"".join(cards)}</div>
</body>
</html>"""

    gallery = out_dir / "gallery.html"
    gallery.write_text(html, encoding="utf-8")
    logger.info(f"Gallery → {gallery}")
    return gallery


# Per-domain orchestrator

def enrich_domain(row: pd.Series, shodan_key: str,
                  screenshot_dir: Optional[Path],
                  take_screenshots: bool,
                  existing_subs: set,
                  jitter_min: float,
                  jitter_max: float) -> Dict:
    """Run the full enrichment pipeline for a single domain. Coordinates port
    probing, TLS inspection, header and tech fingerprinting, screenshots,
    Shodan lookups, passive subdomain discovery, takeover checks, and risk
    scoring. Dead domains (no DNS) skip straight to takeover check and risk
    scoring. Returns a flat dict with every output column populated."""
    domain  = str(row["domain"]).strip()
    dns_ok  = (isinstance(row.get("dns_result"), str)
               and not str(row.get("dns_result", "")).startswith("error"))
    phase1  = str(row.get("primary_type", ""))
    ip      = get_first_ip(domain) if dns_ok else ""
    parts   = domain.split(".")
    root    = ".".join(parts[-2:]) if len(parts) >= 2 else domain
    d_lower = domain.lower()

    out = {
        "domain": domain, "ip": ip, "phase1_type": phase1,
        "is_high_risk": any(kw in d_lower
                            for kw in HIGH_RISK_KEYWORDS + CRITICAL_PATTERNS),
        "risk_score": 0, "risk_tier": "INFO", "risk_reasons": "",
        "scanned_at": datetime.utcnow().isoformat(),
        **EMPTY_ROW,
    }

    # Takeover check runs for all domains, including dead ones
    tkover = check_takeover(domain)
    out.update({
        "cname_chain":       tkover["cname_chain"],
        "takeover_risk":     tkover["takeover_risk"],
        "takeover_provider": tkover["takeover_provider"],
        "takeover_evidence": tkover["takeover_evidence"],
    })

    if not dns_ok:
        score, tier, reasons = risk_score(domain, {
            "phase1_type":       phase1,
            "takeover_risk":     tkover["takeover_risk"],
            "takeover_provider": tkover["takeover_provider"],
        })
        out.update({"risk_score": score, "risk_tier": tier,
                    "risk_reasons": "|".join(reasons)})
        return out

    port_data  = probe_all_ports(domain, out["is_high_risk"], jitter_min, jitter_max)
    open_ports = port_data["open_ports"]
    http_resps = port_data["http_responses"]

    out["open_ports"] = ";".join(str(p) for p in open_ports)
    out["open_port_details"] = " | ".join(
        f"{p}→{r.get('status','')} [{r.get('title','')[:50]}] {r.get('server','')}"
        for p, r in http_resps.items()
    )

    tls_port = next((p for p in open_ports if p in (443, 8443, 9443, 4443)), None)
    tls_data = {}
    if tls_port:
        tls_data = inspect_tls(domain, tls_port)
        out.update({
            "tls_cn":           tls_data.get("cn", ""),
            "tls_issuer":       tls_data.get("issuer", ""),
            "tls_expiry":       tls_data.get("not_after", ""),
            "tls_days_left":    tls_data.get("days_left", ""),
            "tls_expired":      tls_data.get("expired", ""),
            "tls_self_signed":  tls_data.get("self_signed", ""),
            "tls_sans":         ";".join(tls_data.get("sans", [])),
            "tls_san_internal": tls_data.get("san_reveals_internal", ""),
            "tls_error":        tls_data.get("error", ""),
        })
    elif phase1 == "http_ssl_error":
        out["tls_error"] = "ssl_error_from_phase1"

    hdr_data = {}
    for p in sorted(http_resps.keys()):
        raw = http_resps[p].get("headers", {})
        if raw:
            hdr_data = analyse_headers(raw)
            break

    if hdr_data:
        out.update({
            "server_banner":            hdr_data["server_banner"],
            "powered_by":               hdr_data["powered_by"],
            "missing_security_headers": ";".join(hdr_data["missing_security_headers"]),
            "hsts": hdr_data["hsts"],
            "csp":  hdr_data["csp"],
        })

    tech = fingerprint_tech(http_resps)
    out.update({
        "detected_tech":  ";".join(tech["detected_tech"]),
        "cookie_tech":    ";".join(tech["cookie_tech"]),
        "js_libs":        ";".join(tech["js_libs"]),
        "meta_generator": tech["meta_generator"],
    })

    if take_screenshots and screenshot_dir and http_resps:
        first_port = next(iter(sorted(http_resps.keys())))
        snap_url   = http_resps[first_port].get("url", f"https://{domain}")
        out["screenshot_path"] = take_screenshot(domain, snap_url, screenshot_dir) or ""

    if shodan_key and ip:
        sd = shodan_lookup(ip, shodan_key)
        out.update({
            "shodan_ports":   sd.get("shodan_ports", ""),
            "shodan_vulns":   sd.get("shodan_vulns", ""),
            "shodan_banners": sd.get("shodan_banners", ""),
            "shodan_org":     sd.get("shodan_org", ""),
        })

    sub_data = passive_subdomains(root, existing_subs)
    out.update({
        "new_subs_count": sub_data["new_subs_count"],
        "new_subs":       sub_data["new_subs"],
    })

    score, tier, reasons = risk_score(domain, {
        "open_ports":               open_ports,
        "any_200":                  port_data["any_200"],
        "tls":                      tls_data,
        "ssl_error":                phase1 == "http_ssl_error",
        "missing_security_headers": hdr_data.get("missing_security_headers", []),
        "server_banner":            out["server_banner"],
        "server_banner_verbose":    hdr_data.get("server_banner_verbose", False),
        "powered_by":               out["powered_by"],
        "detected_tech":            tech["detected_tech"],
        "takeover_risk":            tkover["takeover_risk"],
        "takeover_provider":        tkover["takeover_provider"],
        "new_subdomains_count":     sub_data["new_subs_count"],
        "phase1_type":              phase1,
    })
    out.update({"risk_score": score, "risk_tier": tier,
                "risk_reasons": "|".join(reasons)})
    return out


# Output builder

_TIER_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def build_output(results: List[Dict], output_path: str):
    """Convert the flat list of result dicts into a 7-sheet Excel workbook.
    Sheets cover overall risk summary, per-port findings, TLS certificate
    details, technology and header analysis, takeover candidates, newly
    discovered subdomains, and a full deep-dive view of high-risk domains."""
    df = pd.DataFrame(results)
    df["_t"] = df["risk_tier"].map(_TIER_ORDER).fillna(99)
    df = df.sort_values(["_t", "risk_score"],
                        ascending=[True, False]).drop(columns=["_t"])

    risk_cols = [
        "domain", "ip", "phase1_type", "is_high_risk",
        "risk_score", "risk_tier", "risk_reasons",
        "open_ports", "open_port_details",
        "detected_tech", "cookie_tech", "meta_generator",
        "tls_expiry", "tls_days_left", "tls_expired", "tls_self_signed",
        "server_banner", "powered_by", "missing_security_headers",
        "takeover_risk", "takeover_provider", "takeover_evidence",
        "new_subs_count", "shodan_vulns", "shodan_ports", "screenshot_path",
    ]
    risk_df = df[[c for c in risk_cols if c in df.columns]]

    port_rows = []
    for _, row in df.iterrows():
        for p in str(row.get("open_ports", "")).split(";"):
            if p.strip() and p != "nan":
                port_rows.append({
                    "domain":    row["domain"], "ip": row.get("ip", ""),
                    "port":      p.strip(),     "risk_tier": row.get("risk_tier", ""),
                    "detail":    row.get("open_port_details", ""),
                })
    port_df = (pd.DataFrame(port_rows) if port_rows
               else pd.DataFrame(columns=["domain","ip","port","risk_tier","detail"]))

    tls_cols = [
        "domain","ip","risk_tier","tls_cn","tls_issuer","tls_expiry",
        "tls_days_left","tls_expired","tls_self_signed",
        "tls_sans","tls_san_internal","tls_error",
    ]
    tls_df = df[[c for c in tls_cols if c in df.columns]]
    tls_df = tls_df[
        (tls_df["tls_cn"].astype(str).str.len() > 0) |
        (tls_df["tls_error"].astype(str).str.len() > 0)
    ]

    tech_cols = [
        "domain","ip","risk_tier",
        "server_banner","powered_by","meta_generator",
        "detected_tech","cookie_tech","js_libs",
        "missing_security_headers","hsts","csp",
    ]
    tech_df = df[[c for c in tech_cols if c in df.columns]]
    tech_df = tech_df[
        (tech_df["server_banner"].astype(str).str.len() > 0) |
        (tech_df["detected_tech"].astype(str).str.len() > 0)
    ]

    tko_cols = [
        "domain","ip","risk_tier","phase1_type",
        "cname_chain","takeover_risk","takeover_provider","takeover_evidence",
    ]
    tko_df = df[[c for c in tko_cols if c in df.columns]]
    tko_df = tko_df[tko_df["takeover_risk"] == True]   # noqa: E712

    sub_rows = []
    for _, row in df.iterrows():
        subs = str(row.get("new_subs", ""))
        if subs and subs != "nan":
            for sub in subs.split(";"):
                if sub.strip():
                    sub_rows.append({
                        "parent_domain":        row["domain"],
                        "discovered_subdomain": sub.strip(),
                        "parent_risk_tier":     row.get("risk_tier", ""),
                    })
    sub_df = (pd.DataFrame(sub_rows) if sub_rows
              else pd.DataFrame(columns=["parent_domain","discovered_subdomain",
                                         "parent_risk_tier"]))

    deep_df = (df[df["is_high_risk"] == True].copy()   # noqa: E712
               if "is_high_risk" in df.columns else df.copy())

    with pd.ExcelWriter(output_path, engine="openpyxl", mode="w") as writer:
        risk_df.to_excel(writer, sheet_name="RISK_SUMMARY",     index=False)
        port_df.to_excel(writer, sheet_name="PORT_FINDINGS",    index=False)
        tls_df.to_excel(writer,  sheet_name="TLS_FINDINGS",     index=False)
        tech_df.to_excel(writer, sheet_name="TECH_AND_HEADERS", index=False)
        tko_df.to_excel(writer,  sheet_name="TAKEOVER_RISKS",   index=False)
        sub_df.to_excel(writer,  sheet_name="NEW_SUBDOMAINS",   index=False)
        deep_df.to_excel(writer, sheet_name="HIGH_RISK_DEEP",   index=False)

    logger.info(f"Excel → {output_path}")


# Runner

def run(input_xlsx: str, output_xlsx: str, shodan_key: str,
        threads: int, take_screenshots: bool,
        jitter_min: float, jitter_max: float):
    """Main scan loop. Reads the Phase 1 Excel, splits domains into live and
    dead sets, runs takeover checks on dead domains sequentially, runs full
    enrichment on live domains concurrently via a thread pool, then writes the
    Excel workbook and HTML gallery."""
    if not HTTPX_AVAILABLE:
        raise SystemExit("[!] httpx is required: pip install httpx[http2]")

    df = pd.read_excel(input_xlsx, engine="openpyxl", sheet_name="results")
    live_mask = df["dns_result"].astype(str).apply(
        lambda x: bool(x) and not x.startswith("error") and x != "nan")
    live_df, dead_df = df[live_mask].copy(), df[~live_mask].copy()

    existing_subs = set(df["domain"].dropna().astype(str).str.lower())
    for cell in df.get("crtsh_subdomains", pd.Series(dtype=str)).dropna().astype(str):
        for sub in cell.split(";"):
            if sub.strip():
                existing_subs.add(sub.strip().lower())

    base_dir       = Path(output_xlsx).parent
    screenshot_dir = base_dir / "screenshots"
    screenshot_dir.mkdir(parents=True, exist_ok=True)

    total_live = len(live_df)
    high_risk  = live_df["domain"].apply(
        lambda d: any(kw in str(d).lower()
                      for kw in HIGH_RISK_KEYWORDS + CRITICAL_PATTERNS)).sum()

    logger.info("═" * 66)
    logger.info("EASM PHASE 2 v4 — Best-of-both merged build")
    logger.info(f"Input: {input_xlsx}  |  Output: {output_xlsx}")
    logger.info(f"Live: {total_live}  |  High-risk: {high_risk}  |  Dead: {len(dead_df)}")
    logger.info(f"Threads: {threads}  |  Jitter: {jitter_min:.2f}–{jitter_max:.2f}s")
    logger.info(f"Shodan: {'ON' if shodan_key else 'OFF'}  |  "
                f"Screenshots: {'Playwright ON' if (take_screenshots and PLAYWRIGHT_AVAILABLE) else 'gallery only'}")
    logger.info(f"Takeover providers: {len(TAKEOVER_FINGERPRINTS)}  |  "
                f"Tech signatures: {len(BODY_SIGNATURES)}")
    logger.info(f"Started: {datetime.utcnow().isoformat()} UTC")
    logger.info("═" * 66)

    if take_screenshots:
        browser = init_playwright()
        if browser:
            logger.info("Playwright browser initialised (shared instance)")
        else:
            logger.warning("Playwright unavailable — screenshots disabled")

    results: List[Dict]          = []
    completed                    = 0
    screenshot_records: List[Dict] = []

    logger.info(f"Checking {len(dead_df)} dead domains for takeover risk...")
    for _, row in dead_df.iterrows():
        tkover  = check_takeover(str(row["domain"]))
        phase1  = str(row.get("primary_type", ""))
        score, tier, reasons = risk_score(str(row["domain"]), {
            "phase1_type":       phase1,
            "takeover_risk":     tkover["takeover_risk"],
            "takeover_provider": tkover["takeover_provider"],
        })
        rec = {
            "domain": str(row["domain"]), "ip": "", "phase1_type": phase1,
            "is_high_risk": False, "risk_score": score, "risk_tier": tier,
            "risk_reasons": "|".join(reasons),
            "scanned_at": datetime.utcnow().isoformat(),
            **EMPTY_ROW,
        }
        rec.update({
            "cname_chain":       tkover["cname_chain"],
            "takeover_risk":     tkover["takeover_risk"],
            "takeover_provider": tkover["takeover_provider"],
            "takeover_evidence": tkover["takeover_evidence"],
        })
        results.append(rec)
        if tkover["takeover_risk"]:
            logger.warning(f"TAKEOVER RISK: {row['domain']} → {tkover['takeover_provider']}")

    logger.info(f"\nEnriching {total_live} live domains...\n")
    rows = [row for _, row in live_df.iterrows()]

    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {
            executor.submit(
                enrich_domain, row, shodan_key, screenshot_dir,
                take_screenshots, existing_subs, jitter_min, jitter_max
            ): row["domain"]
            for row in rows
        }
        for fut in as_completed(futures):
            domain = futures[fut]
            try:
                result = fut.result()
            except Exception as e:
                logger.exception(f"Worker error for {domain}: {e}")
                result = {
                    "domain": domain, "ip": "", "phase1_type": "worker_error",
                    "is_high_risk": False, "risk_score": 0, "risk_tier": "INFO",
                    "risk_reasons": str(e),
                    "scanned_at": datetime.utcnow().isoformat(),
                    **EMPTY_ROW,
                }
            results.append(result)
            completed += 1

            tier    = result.get("risk_tier", "INFO")
            icon    = {"CRITICAL":"🔴","HIGH":"🟠","MEDIUM":"🟡",
                       "LOW":"🟢","INFO":"⚪"}.get(tier, "⚪")
            ports_s = result.get("open_ports", "") or "—"
            tech_s  = (result.get("detected_tech", "") or "")[:40] or "—"
            tko     = " ⚠️ TAKEOVER" if result.get("takeover_risk") else ""
            logger.info(f"[{completed:>3}/{total_live}] {domain:<42} "
                        f"{icon} {tier:<8} score={result.get('risk_score',0):<3} "
                        f"ports=[{ports_s}]{tko}")
            if tech_s != "—":
                logger.info(f"    └─ tech: {tech_s}")

            first_p = str(result.get("open_ports","")).split(";")[0].strip()
            scheme  = "https" if first_p in ("443","8443") else "http"
            url     = (f"{scheme}://{domain}" if first_p in ("80","443","")
                       else f"{scheme}://{domain}:{first_p}")
            screenshot_records.append({
                "domain":  domain, "url": url, "tier": tier,
                "score":   result.get("risk_score", 0),
                "reasons": result.get("risk_reasons", ""),
                "png":     result.get("screenshot_path", ""),
            })

    close_playwright()

    build_output(results, output_xlsx)
    build_html_gallery(screenshot_records, screenshot_dir)

    res_df      = pd.DataFrame(results)
    tier_counts = res_df["risk_tier"].value_counts()
    takeovers   = int((res_df.get("takeover_risk", pd.Series(dtype=bool)) == True).sum())   # noqa: E712
    new_subs    = int(pd.to_numeric(
        res_df.get("new_subs_count", pd.Series(dtype=float)),
        errors="coerce").fillna(0).sum())
    vulns_count = int(
        (res_df.get("shodan_vulns", pd.Series(dtype=str))
         .astype(str).str.len() > 2).sum())
    open_count = int(
        res_df.get("open_ports", pd.Series(dtype=str)).astype(str)
        .apply(lambda x: len([p for p in x.split(";") if p.strip() and p != "nan"]))
        .sum())
    tech_count = int(
        (res_df.get("detected_tech", pd.Series(dtype=str))
         .astype(str).str.len() > 2).sum())

    logger.info("═" * 66)
    logger.info(f"PHASE 2 COMPLETE — {datetime.utcnow().isoformat()} UTC")
    logger.info("─" * 66)
    for t in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        icon = {"CRITICAL":"🔴","HIGH":"🟠","MEDIUM":"🟡",
                "LOW":"🟢","INFO":"⚪"}[t]
        logger.info(f"  {icon} {t:<10} {int(tier_counts.get(t, 0)):>4} domains")
    logger.info("─" * 66)
    logger.info(f"  Open ports found     : {open_count}")
    logger.info(f"  Tech fingerprints    : {tech_count} domains identified")
    logger.info(f"  Takeover risks       : {takeovers}" +
                (" ⚠️" if takeovers else ""))
    logger.info(f"  New subs discovered  : {new_subs}")
    if vulns_count:
        logger.warning(f"  Shodan CVEs          : {vulns_count} domains ⚠️")
    logger.info(f"  Gallery              : {screenshot_dir}/gallery.html")
    logger.info("═" * 66)


# CLI

def make_output_path(input_xlsx: str, output_arg: Optional[str]) -> str:
    """Derive a timestamped output path next to the input file if the user
    did not specify --output explicitly."""
    if output_arg:
        return output_arg
    p  = Path(input_xlsx)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    return str(p.parent / f"{p.stem}.phase2.{ts}.xlsx")


def main():
    """Parse CLI arguments, set up the file log handler, run a dry-run info
    dump if requested, then hand off to run() for the full scan."""
    parser = argparse.ArgumentParser(
        description="EASM Phase 2 v4 — merged best-of-both",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python easm_phase2.py 1_results.xlsx
  python easm_phase2.py 1_results.xlsx --shodan-key abc123
  python easm_phase2.py 1_results.xlsx --screenshots
  python easm_phase2.py 1_results.xlsx --threads 16 --rate-min 0.1 --rate-max 0.5
  python easm_phase2.py 1_results.xlsx --output my_p2.xlsx
  python easm_phase2.py 1_results.xlsx --dry-run
        """
    )
    parser.add_argument("input")
    parser.add_argument("--output",      default=None)
    parser.add_argument("--shodan-key",  default="")
    parser.add_argument("--screenshots", action="store_true",
                        help="Enable Playwright screenshots "
                             "(requires: playwright install chromium)")
    parser.add_argument("--threads",     type=int, default=THREAD_COUNT)
    parser.add_argument("--rate-min",    type=float, default=JITTER_MIN_DEFAULT,
                        help="Min jitter between probes in seconds (default 0.15)")
    parser.add_argument("--rate-max",    type=float, default=JITTER_MAX_DEFAULT,
                        help="Max jitter between probes in seconds (default 0.80)")
    parser.add_argument("--dry-run",     action="store_true")
    args = parser.parse_args()

    output_xlsx = make_output_path(args.input, args.output)

    try:
        log_path = Path(output_xlsx).with_suffix(".log")
        fh = logging.FileHandler(log_path)
        fh.setFormatter(_log_fmt)
        logger.addHandler(fh)
    except OSError:
        pass

    if args.dry_run:
        logger.info("DRY RUN — no probes will be executed")
        logger.info(f"Input     : {args.input}")
        logger.info(f"Output    : {output_xlsx}")
        logger.info(f"Threads   : {args.threads}")
        logger.info(f"Shodan    : {'yes' if args.shodan_key else 'no'}")
        logger.info(f"Screenshots: {'yes (Playwright)' if (args.screenshots and PLAYWRIGHT_AVAILABLE) else 'gallery only'}")
        logger.info(f"Jitter    : {args.rate_min:.2f}–{args.rate_max:.2f}s")
        logger.info(f"Std ports : {STANDARD_PORTS}")
        logger.info(f"Deep ports: {DEEP_PORTS}")
        logger.info(f"Takeover  : {len(TAKEOVER_FINGERPRINTS)} providers")
        logger.info(f"Tech sigs : {len(BODY_SIGNATURES)} signatures")
        sys.exit(0)

    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    run(args.input, output_xlsx, args.shodan_key, args.threads,
        args.screenshots, args.rate_min, args.rate_max)


if __name__ == "__main__":
    main()
