# PhishGuard — Multi-Layer Phishing URL Analyzer

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-Backend-009688.svg)](https://fastapi.tiangolo.com/)
[![Unit Tests](https://img.shields.io/badge/Tests-17%20Passing-brightgreen.svg)](#testing)
[![GitHub Pages](https://img.shields.io/badge/Dashboard-GitHub%20Pages-informational.svg)](https://nirant07.github.io/phish-guard/)

A multi-layered phishing and malicious URL detection engine built in Python, paired with a FastAPI REST backend and a lightweight dark-mode web dashboard.

> **Live UI Preview:** [https://nirant07.github.io/phish-guard/](https://nirant07.github.io/phish-guard/)  
> *Note: GitHub Pages and Netlify only host static frontends. The live dashboard requires the Python FastAPI backend (`api.py`) to be running locally or on a Python host to execute scans, protect API keys, and perform DNS/WHOIS/SSL/content inspection.*

---

## Why I Built This Project

Most simple URL checkers rely on a single blacklist lookup or basic string matching. That leaves a gap when an attacker registers a fresh domain, spins up a typosquatted link on a free static host, or hides behind multiple redirects before a blacklist catches up.

I built **PhishGuard** to combine live threat intelligence (VirusTotal and Google Safe Browsing) with offline lexical heuristics, infrastructure checks (WHOIS, DNS, SSL), and safe HTML/JavaScript inspection—so even brand-new, unscanned phishing links get flagged with a transparent, layer-by-layer breakdown.

---

## Architecture & Detection Layers

Every submitted URL passes through a **5-layer pipeline** inside `analyzer.py`, producing a clamped `0–100` risk score and a structured JSON report:

```text
Input URL
   │
   ▼
[Layer 1] Unfurl, SSRF Guard & Punycode Normalization
   │      (single-fetch with 2 MB cap, redirect chain, IDN homographs)
   ▼
[Layer 2] Live Threat Intelligence
   │      (VirusTotal v3 + Google Safe Browsing v5)
   ▼
[Layer 3] Lexical & Infrastructure Analysis
   │      (URL length, IP/@ tricks, TLDs, typosquatting, entropy,
   │       open-redirect params, HTTPS/SSL, DNS MX/NS, WHOIS age)
   ▼
[Layer 4] Content & Static Behavior Inspection
   │      (title/brand mismatch, meta-refresh, password fields,
   │       external form actions, hidden iframes, obfuscated JS)
   ▼
[Layer 5] Verdict Scoring & Clamping
          (0–29: LOW RISK | 30–59: SUSPICIOUS | 60–100: HIGH RISK)
```

| Layer | What It Checks | Why It Matters |
|---|---|---|
| **1. Unfurl & SSRF Guard** | Blocks private/loopback/link-local IPs (`ipaddress`), detects URL shorteners, follows up to 10 redirects in a single stream fetch (2 MB safety cap), and converts hostnames to Punycode (`xn--`). | Prevents Server-Side Request Forgery (SSRF), avoids double-fetching, and catches IDN homograph attacks (e.g., Cyrillic `а` in `paypаl.com`). |
| **2. Threat Intelligence** | Queries **VirusTotal v3** (tuned so 1 vendor flags as low-consensus `+25` instead of instantly high risk) and **Google Safe Browsing v5** (`alt=json`). | Catches known phishing, malware, and social engineering URLs verified by major security vendors. |
| **3. Lexical & Infrastructure** | Checks URL length, `@` obfuscation, raw IPv4/IPv6 hosts, abused TLDs (`.xyz`, `.tk`, etc.), free static hosts (`.pages.dev`, `.netlify.app`), open-redirect query params (`?redirect=`), brand spoofing in subdomains, leetspeak/edit-distance typosquatting (`paypa1` → `paypal`), Shannon entropy, SSL certificate validity/age, DNS `NS`/`MX` records (`dnspython`), and WHOIS domain age. | Catches zero-day phishing URLs before they appear on any blacklist. |
| **4. Content Inspection** | Parses HTML (`BeautifulSoup`) only when `Content-Type` is `text/html`: checks `<title>` vs. brand mismatch, meta-refresh redirects, password input fields, forms posting to external domains, hidden iframes, obfuscated JS (`eval(`, `atob(`, `unescape(`, `fromCharCode(`), and urgency keywords. | Spots credential-harvesting pages and client-side tricks inside the page itself. |
| **5. Verdict Engine** | Sums weighted layer scores and clamps between `0` and `100`. | Outputs a clear verdict: **LOW RISK**, **SUSPICIOUS**, or **HIGH RISK**. |

---

## Project Structure

```text
phish-guard/
├── analyzer.py        # Core 5-layer PhishingAnalyzer engine
├── api.py             # FastAPI REST wrapper (/api/scan) with CORS enabled
├── main.py            # Command-line (CLI) runner for quick terminal scans
├── test_analyzer.py   # Automated unit test suite (17 tests)
├── requirements.txt   # Python dependencies
├── .gitignore         # Excludes .env, caches, and virtual environments
└── docs/
    └── index.html     # Standalone dark-mode web dashboard (GitHub Pages)
```

* **`analyzer.py`** — Contains `PhishingAnalyzer`, the SSRF guard (`is_private_or_internal_host`), `shannon_entropy`, and all five analysis layers.
* **`api.py`** — Exposes `GET /` (health check) and `POST /api/scan` (`{"url": "..."}`) with CORS configured so the frontend can communicate from GitHub Pages, Netlify, or local files.
* **`main.py`** — CLI tool that formats the `analyzer.py` report into readable terminal sections.
* **`docs/index.html`** — Zero-dependency frontend (HTML/CSS/JS) featuring a risk score bar, color-coded verdict badge, sample test chips, and per-layer findings.

---

## Local Setup & Usage

Because static hosts (GitHub Pages / Netlify) cannot run Python code or securely store API keys, run the backend locally to use the full analyzer.

### 1. Clone the Repository
```bash
git clone [https://github.com/Nirant07/phish-guard.git](https://github.com/Nirant07/phish-guard.git)
cd phish-guard
```

### 2. Install Dependencies
```bash
python -m pip install -r requirements.txt
```

### 3. Configure API Keys (Optional, Recommended)
Create a `.env` file in the root directory (it is already ignored by `.gitignore`):
```env
VIRUSTOTAL_API_KEY=your_virustotal_api_key_here
GOOGLE_SAFE_BROWSING_API_KEY=your_google_safe_browsing_api_key_here
```
* Both **VirusTotal** and **Google Safe Browsing** offer free tiers for non-commercial use.
* If you leave `.env` out, Layer 2 gracefully skips API calls and Layers 1, 3, and 4 still run normally.

### 4. Option A — Run via Command Line (CLI)
```bash
python main.py "[https://testsafebrowsing.appspot.com/s/phishing.html](https://testsafebrowsing.appspot.com/s/phishing.html)"
```

### 5. Option B — Run the Web Dashboard
Start the FastAPI backend:
```bash
python -m uvicorn api:app --reload --port 8000
```
Then open **`docs/index.html`** in your browser (or visit [https://nirant07.github.io/phish-guard/](https://nirant07.github.io/phish-guard/) while your local backend is running). By default, `docs/index.html` connects to `http://127.0.0.1:8000`.

*To deploy the backend publicly (e.g., on Hugging Face Spaces, Koyeb, or Railway), host `api.py` + `analyzer.py` + `requirements.txt` with your API keys set as environment variables, then update `API_BASE` in `docs/index.html` to your live backend URL.*

---

## Testing

Run the automated unit test suite (no internet connection or API keys required):
```bash
python -m unittest test_analyzer.py
```

---

## Safe Test URLs

| Test Case | URL |
|---|---|
| Clean baseline | `https://www.google.com` |
| Official phishing trigger (GSB/VT) | `https://testsafebrowsing.appspot.com/s/phishing.html` |
| Typosquatting + free host + open redirect | `https://paypa1-secure.pages.dev/?redirect=https://evil.com` |
| Punycode / homograph domain | `https://xn--pple-43d.com` |
| Expired SSL certificate | `https://expired.badssl.com` |
| SSRF guard (internal/loopback) | `http://127.0.0.1:8000` |
