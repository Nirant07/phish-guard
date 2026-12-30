import base64
import difflib
import ipaddress
import math
import os
import re
import socket
import ssl
from collections import Counter
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlparse

import dns.resolver
import requests
import tldextract
import whois
from bs4 import BeautifulSoup
from dotenv import load_dotenv

load_dotenv()

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "zip", "mov",
    "work", "click", "link", "support", "rest", "fit", "cam"
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "rb.gy", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "cutt.ly", "shorturl.at"
}

ABUSED_HOSTING_SUFFIXES = (
    ".pages.dev", ".netlify.app", ".workers.dev", ".vercel.app",
    ".github.io", ".gitlab.io", ".weebly.com", ".wixsite.com"
)

HIGH_VALUE_BRANDS = [
    "paypal", "google", "microsoft", "apple", "amazon", "netflix",
    "facebook", "instagram", "chase", "wellsfargo", "sbi", "hdfc",
    "icici", "axisbank", "binance", "coinbase", "github", "dropbox"
]

URGENCY_KEYWORDS = [
    "verify your account", "account suspended", "urgent action",
    "confirm your identity", "password expired", "unusual login",
    "click here immediately", "update payment", "limited time"
]

OBFUSCATED_JS_PATTERNS = [
    (r"\beval\s*\(", "eval()"),
    (r"\batob\s*\(", "atob()"),
    (r"\bunescape\s*\(", "unescape()"),
    (r"document\.write\s*\(\s*unescape", "document.write(unescape)"),
    (r"fromCharCode\s*\(", "String.fromCharCode()"),
]

REDIRECT_PARAM_NAMES = {"url", "redirect", "next", "dest", "destination", "target", "goto", "return"}

MAX_DOWNLOAD_BYTES = 2 * 1024 * 1024  # 2 MB cap
MAX_REDIRECTS = 10

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
    )
}


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def is_private_or_internal_host(hostname: str) -> bool:
    """Resolve hostname and block loopback, private, link-local, or reserved IPs (SSRF guard)."""
    if not hostname:
        return True
    try:
        ip = ipaddress.ip_address(hostname)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(hostname, None)
        for info in infos:
            ip_str = info[4][0]
            ip = ipaddress.ip_address(ip_str)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                return True
    except socket.gaierror:
        return False
    return False


class PhishingAnalyzer:
    def __init__(self):
        self.vt_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
        self.gsb_key = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()

    def analyze(self, raw_url: str) -> dict:
        url = raw_url.strip()
        if not url.startswith(("http://", "https://")):
            url = "http://" + url

        report = {
            "input_url": raw_url,
            "final_url": url,
            "redirect_chain": [],
            "risk_score": 0,
            "verdict": "SAFE",
            "findings": [],
            "layers": {}
        }

        # Layer 1: Single-Fetch Unfurling, SSRF Guard & Punycode Normalization
        final_url, redirects, html_body, content_type, l1_score, l1_notes = self._layer1_unfurl_and_fetch(url)
        report["final_url"] = final_url
        report["redirect_chain"] = redirects
        report["risk_score"] += l1_score
        report["findings"].extend(l1_notes)
        report["layers"]["unfurl_and_normalization"] = l1_notes

        parsed = urlparse(final_url)
        ext = tldextract.extract(final_url)
        domain = f"{ext.domain}.{ext.suffix}" if ext.suffix else ext.domain
        hostname = parsed.hostname or ""

        # Layer 2: Live Threat Intelligence APIs
        l2_score, l2_notes = self._layer2_threat_intel(final_url)
        report["risk_score"] += l2_score
        report["findings"].extend(l2_notes)
        report["layers"]["threat_intelligence"] = l2_notes

        # Layer 3: Lexical, Typosquatting, Entropy, DNS, WHOIS & SSL Checks
        l3_score, l3_notes = self._layer3_deep_inspection(final_url, parsed, ext, domain, hostname)
        report["risk_score"] += l3_score
        report["findings"].extend(l3_notes)
        report["layers"]["lexical_and_infrastructure"] = l3_notes

        # Layer 4: Content, JS Obfuscation, Meta-Refresh & Brand-Title Inspection
        l4_score, l4_notes = self._layer4_content_inspection(html_body, content_type, domain, ext.domain.lower())
        report["risk_score"] += l4_score
        report["findings"].extend(l4_notes)
        report["layers"]["content_inspection"] = l4_notes

        # Layer 5: Final Verdict & Clamping
        score = min(100, report["risk_score"])
        report["risk_score"] = score
        if score >= 60:
            report["verdict"] = "HIGH RISK (PHISHING / MALICIOUS)"
        elif score >= 30:
            report["verdict"] = "SUSPICIOUS (PROCEED WITH CAUTION)"
        else:
            report["verdict"] = "LOW RISK (LIKELY SAFE)"

        return report

    def _layer1_unfurl_and_fetch(self, url: str):
        score = 0
        notes = []
        redirects = []
        final_url = url
        html_body = ""
        content_type = ""

        # Check if initial URL is a known shortener
        init_ext = tldextract.extract(url)
        init_dom = f"{init_ext.domain}.{init_ext.suffix}".lower() if init_ext.suffix else ""
        if init_dom in URL_SHORTENERS:
            score += 10
            notes.append(f"Uses URL shortener ({init_dom}); inspect final destination carefully.")

        # SSRF guard before making any outbound request
        init_host = urlparse(url).hostname or ""
        if is_private_or_internal_host(init_host):
            score += 40
            notes.append(f"SSRF guard blocked request to private/internal host: {init_host}")
            return final_url, redirects, html_body, content_type, score, notes

        session = requests.Session()
        session.max_redirects = MAX_REDIRECTS

        try:
            with session.get(url, headers=HEADERS, timeout=8, allow_redirects=True, stream=True) as resp:
                redirects = [r.url for r in resp.history]
                final_url = resp.url
                content_type = resp.headers.get("Content-Type", "")

                if len(redirects) >= 3:
                    score += 15
                    notes.append(f"Excessive redirects detected ({len(redirects)} hops).")
                elif len(redirects) > 0:
                    notes.append(f"Redirected {len(redirects)} time(s) to {final_url}.")

                # Download body once with 2 MB cap (only for HTML)
                if "text/html" in content_type.lower():
                    chunks = []
                    total = 0
                    for chunk in resp.iter_content(chunk_size=8192):
                        total += len(chunk)
                        if total > MAX_DOWNLOAD_BYTES:
                            notes.append("Response exceeded 2 MB safety cap; truncated content analysis.")
                            break
                        chunks.append(chunk)
                    raw_bytes = b"".join(chunks)
                    html_body = raw_bytes.decode(resp.encoding or "utf-8", errors="ignore")
        except requests.TooManyRedirects:
            score += 25
            notes.append(f"Exceeded maximum redirect limit ({MAX_REDIRECTS} hops).")
        except requests.RequestException as exc:
            notes.append(f"Could not fetch URL / follow redirects ({exc.__class__.__name__}).")

        # Homograph / Punycode check on final URL
        hostname = urlparse(final_url).hostname or ""
        try:
            punycode = hostname.encode("idna").decode("ascii")
            if "xn--" in punycode:
                score += 35
                notes.append(f"Homograph/Punycode domain detected: {punycode}")
        except UnicodeError:
            score += 20
            notes.append("Invalid or obfuscated Unicode characters in hostname.")

        return final_url, redirects, html_body, content_type, score, notes

    def _layer2_threat_intel(self, url: str):
        score = 0
        notes = []

        # VirusTotal v3 URL Lookup (with single-engine false-positive tuning)
        if self.vt_key:
            try:
                url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
                vt_resp = requests.get(
                    f"https://www.virustotal.com/api/v3/urls/{url_id}",
                    headers={"x-apikey": self.vt_key},
                    timeout=10
                )
                if vt_resp.status_code == 200:
                    stats = vt_resp.json()["data"]["attributes"]["last_analysis_stats"]
                    malicious = stats.get("malicious", 0)
                    suspicious = stats.get("suspicious", 0)
                    if malicious == 1:
                        score += 25
                        notes.append("VirusTotal: 1 engine flagged URL (low consensus; verify manually).")
                    elif malicious >= 2:
                        score += min(80, 40 + malicious * 10)
                        notes.append(f"VirusTotal flagged URL as malicious ({malicious} engines).")
                    elif suspicious > 0:
                        score += 20
                        notes.append(f"VirusTotal flagged URL as suspicious ({suspicious} engines).")
                    else:
                        notes.append("VirusTotal: 0 engines flagged this URL.")
                elif vt_resp.status_code == 404:
                    notes.append("VirusTotal: URL not yet in database (unscanned/new).")
                else:
                    notes.append(f"VirusTotal returned HTTP {vt_resp.status_code}.")
            except requests.RequestException as exc:
                notes.append(f"VirusTotal check failed ({exc.__class__.__name__}).")
        else:
            notes.append("VirusTotal API key not configured (skipped).")

        # Google Safe Browsing v5 URL Search (alt=json fix)
        if self.gsb_key:
            try:
                gsb_resp = requests.get(
                    "https://safebrowsing.googleapis.com/v5/urls:search",
                    params={"key": self.gsb_key, "urls": url, "alt": "json"},
                    timeout=10
                )
                if gsb_resp.status_code == 200:
                    threats = gsb_resp.json().get("threats", [])
                    if threats:
                        threat_types = [t.get("threatTypes", []) for t in threats]
                        score += 80
                        notes.append(f"Google Safe Browsing FLAGGED URL: {threat_types}")
                    else:
                        notes.append("Google Safe Browsing: No known threats.")
                else:
                    notes.append(f"Google Safe Browsing returned HTTP {gsb_resp.status_code}.")
            except Exception as exc:
                notes.append(f"Google Safe Browsing check failed ({exc.__class__.__name__}).")
        else:
            notes.append("Google Safe Browsing API key not configured (skipped).")

        return score, notes

    def _layer3_deep_inspection(self, url, parsed, ext, domain, hostname):
        score = 0
        notes = []

        # Lexical checks
        if len(url) > 75:
            score += 10
            notes.append(f"Unusually long URL ({len(url)} characters).")

        if "@" in url:
            score += 30
            notes.append("Contains '@' symbol (often used to mask the real destination).")

        is_ip = False
        if hostname:
            try:
                ipaddress.ip_address(hostname)
                is_ip = True
                score += 35
                notes.append(f"Uses raw IP address instead of domain name: {hostname}")
            except ValueError:
                pass

        if ext.suffix.lower() in SUSPICIOUS_TLDS:
            score += 20
            notes.append(f"Uses commonly abused top-level domain (.{ext.suffix}).")

        if any(hostname.lower().endswith(s) for s in ABUSED_HOSTING_SUFFIXES):
            score += 15
            notes.append(f"Hosted on a free static/hosting platform often abused by phishing kits ({domain}).")

        if ext.subdomain and ext.subdomain.count(".") >= 2:
            score += 15
            notes.append(f"Deeply nested subdomains detected: {ext.subdomain}")

        # Open-redirect / embedded URL query parameters
        query_params = parse_qs(parsed.query)
        for key, vals in query_params.items():
            if key.lower() in REDIRECT_PARAM_NAMES:
                for val in vals:
                    if val.startswith(("http://", "https://")):
                        score += 15
                        notes.append(f"Query parameter '{key}' contains an embedded redirect URL.")
                        break

        # Brand spoofing in subdomain
        lower_sub = (ext.subdomain or "").lower()
        lower_dom = (ext.domain or "").lower()
        for brand in HIGH_VALUE_BRANDS:
            if brand in lower_sub and brand not in lower_dom:
                score += 35
                notes.append(f"Possible brand spoofing: '{brand}' appears in subdomain, not main domain.")
                break

        # Typosquatting detection on domain & subdomain tokens (e.g., paypa1-secure, g00gle-login)
        tokens = set(re.split(r"[-._]", f"{lower_sub}.{lower_dom}"))
        typosquat_found = False
        for token in tokens:
            if len(token) < 4 or token in HIGH_VALUE_BRANDS:
                continue
            normalized = token.translate(str.maketrans("01345", "oleas"))
            for brand in HIGH_VALUE_BRANDS:
                ratio = difflib.SequenceMatcher(None, normalized, brand).ratio()
                if ratio >= 0.82:
                    score += 30
                    notes.append(f"Possible typosquatting token '{token}' closely mimics '{brand}'.")
                    typosquat_found = True
                    break
            if typosquat_found:
                break

        # Shannon entropy check on domain + path
        dom_entropy = shannon_entropy(lower_dom)
        if len(lower_dom) >= 12 and dom_entropy >= 3.6:
            score += 15
            notes.append(f"High domain entropy ({dom_entropy:.2f}); looks randomly generated.")

        # HTTPS & SSL certificate check
        if parsed.scheme != "https":
            score += 15
            notes.append("Connection is not using HTTPS.")
        elif hostname and not is_private_or_internal_host(hostname):
            try:
                ctx = ssl.create_default_context()
                with socket.create_connection((hostname, 443), timeout=5) as sock:
                    with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                        cert = ssock.getpeercert()
                        not_before = cert.get("notBefore")
                        if not_before:
                            issued = datetime.strptime(not_before, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                            age_days = (datetime.now(timezone.utc) - issued).days
                            if age_days < 14:
                                score += 15
                                notes.append(f"SSL certificate is very new ({age_days} days old).")
            except Exception:
                score += 25
                notes.append("SSL/TLS certificate verification failed.")

        # DNS record check (MX / NS)
        if domain and not is_ip:
            try:
                ns_records = dns.resolver.resolve(domain, "NS", lifetime=4)
                if not ns_records:
                    notes.append("No NS DNS records found.")
            except Exception:
                score += 10
                notes.append("DNS NS record lookup failed.")

            try:
                dns.resolver.resolve(domain, "MX", lifetime=4)
            except Exception:
                notes.append("Domain has no MX (mail) records.")

        # WHOIS domain age check
        if domain and not is_ip:
            try:
                w = whois.whois(domain)
                created = w.creation_date
                if isinstance(created, list):
                    created = created[0]
                if created:
                    if created.tzinfo is None:
                        created = created.replace(tzinfo=timezone.utc)
                    age_days = (datetime.now(timezone.utc) - created).days
                    if age_days < 30:
                        score += 35
                        notes.append(f"Domain is newly registered ({age_days} days old).")
                    elif age_days < 180:
                        score += 15
                        notes.append(f"Domain is relatively young ({age_days} days old).")
                    else:
                        notes.append(f"Domain age: {age_days} days.")
            except Exception:
                score += 10
                notes.append("WHOIS domain age lookup unavailable.")

        return score, notes

    def _layer4_content_inspection(self, html_body: str, content_type: str, domain: str, main_domain_label: str):
        score = 0
        notes = []

        if not html_body or "text/html" not in content_type.lower():
            return score, notes

        soup = BeautifulSoup(html_body, "html.parser")

        # Title vs. Brand mismatch
        if soup.title and soup.title.string:
            title_lower = soup.title.string.lower()
            for brand in HIGH_VALUE_BRANDS:
                if brand in title_lower and brand not in main_domain_label:
                    score += 30
                    notes.append(f"Page title mentions '{brand}' but domain is '{domain}'.")
                    break

        # Meta-refresh redirect detection
        for meta in soup.find_all("meta", attrs={"http-equiv": True}):
            if meta["http-equiv"].lower() == "refresh":
                score += 15
                notes.append("HTML meta-refresh redirect detected.")
                break

        # Password input detection
        pwd_inputs = soup.find_all("input", {"type": "password"})
        if pwd_inputs:
            notes.append(f"Page contains {len(pwd_inputs)} password input field(s).")

        # Form action pointing to an external domain
        for form in soup.find_all("form"):
            action = form.get("action", "")
            if action.startswith(("http://", "https://")):
                action_ext = tldextract.extract(action)
                if action_ext.suffix:
                    action_dom = f"{action_ext.domain}.{action_ext.suffix}"
                else:
                    action_dom = urlparse(action).hostname or action_ext.domain
                if action_dom and action_dom != domain:
                    score += 30
                    notes.append(f"Form submits data to external domain: {action_dom}")
                    break

        # Hidden iframes
        for iframe in soup.find_all("iframe"):
            style = (iframe.get("style") or "").replace(" ", "").lower()
            if "display:none" in style or "visibility:hidden" in style:
                score += 20
                notes.append("Hidden iframe detected in HTML.")
                break

        # Obfuscated JavaScript detection
        scripts_text = " ".join(s.get_text(" ", strip=True) for s in soup.find_all("script"))
        if scripts_text:
            matched_js = [label for pattern, label in OBFUSCATED_JS_PATTERNS if re.search(pattern, scripts_text)]
            if matched_js:
                score += 15
                notes.append(f"Potentially obfuscated JS patterns found: {', '.join(matched_js[:3])}")

        # Social engineering urgency text
        page_text = soup.get_text(" ", strip=True).lower()
        matched_urgency = [kw for kw in URGENCY_KEYWORDS if kw in page_text]
        if matched_urgency:
            score += 15
            notes.append(f"Urgency keywords found: {', '.join(matched_urgency[:3])}")

        return score, notes