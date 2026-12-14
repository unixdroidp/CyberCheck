#!/usr/bin/env python3
"""
CyberCheck - free, open-source cybersecurity toolkit for everyone.

  password   Password strength + Have I Been Pwned breach check (k-anonymity)
  url        Phishing / scam link scanner (offline heuristics)
  hash       Hash a file and verify it against an expected checksum
  identify   Identify a hash type (MD5, SHA-1, SHA-256, bcrypt, ...)
  headers    Website security headers, cookie flags and TLS certificate check
  email      Email header analyzer (SPF / DKIM / DMARC, spoofing signs)

Pure Python 3.8+ standard library. No pip install needed.
Author : Pushpendra Vishwakarma (UnixDroid) - https://github.com/unixdroidp
License: MIT
Use only on systems, sites and data you own or are allowed to test.
"""

from __future__ import annotations

import argparse
import datetime as dt
import email
import email.policy
import getpass
import hashlib
import ipaddress
import json
import math
import os
import re
import socket
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

__version__ = "1.0.0"
UA = f"CyberCheck/{__version__} (+https://github.com/unixdroidp/CyberCheck)"

# --------------------------------------------------------------------------- #
# Output helpers
# --------------------------------------------------------------------------- #

_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
_C = {"red": "31", "green": "32", "yellow": "33", "blue": "34", "bold": "1", "dim": "2"}


def c(text: str, color: str) -> str:
    return f"\033[{_C[color]}m{text}\033[0m" if _COLOR else text


def banner() -> None:
    print(c(r"""
   ____      _               ____ _               _
  / ___|   _| |__   ___ _ __/ ___| |__   ___  ___| | __
 | |  | | | | '_ \ / _ \ '__| |   | '_ \ / _ \/ __| |/ /
 | |__| |_| | |_) |  __/ |  | |___| | | |  __/ (__|   <
  \____\__, |_.__/ \___|_|   \____|_| |_|\___|\___|_|\_\
       |___/   by UnixDroid  ·  v""" + __version__, "red"))


def level_color(level: str) -> str:
    return {"HIGH": "red", "MEDIUM": "yellow", "LOW": "green",
            "FAIL": "red", "WARN": "yellow", "PASS": "green", "INFO": "blue"}.get(level, "bold")


# --------------------------------------------------------------------------- #
# 1. Password strength + breach check
# --------------------------------------------------------------------------- #

COMMON_PASSWORDS = {
    "password", "123456", "12345678", "123456789", "1234567890", "qwerty", "qwerty123",
    "abc123", "111111", "000000", "123123", "admin", "admin123", "root", "toor",
    "letmein", "welcome", "iloveyou", "monkey", "dragon", "football", "cricket",
    "sunshine", "princess", "passw0rd", "p@ssw0rd", "india", "india123", "master",
    "shadow", "superman", "baseball", "trustno1", "login", "starwars", "hello",
    "freedom", "whatever", "qazwsx", "zaq12wsx", "pass", "test", "guest", "default",
}
SEQUENCES = ["abcdefghijklmnopqrstuvwxyz", "0123456789", "qwertyuiop", "asdfghjkl", "zxcvbnm"]


def _has_sequence(pw: str, n: int = 4) -> bool:
    low = pw.lower()
    for seq in SEQUENCES:
        for s in (seq, seq[::-1]):
            for i in range(len(s) - n + 1):
                if s[i:i + n] in low:
                    return True
    return False


def password_strength(pw: str) -> dict:
    """Estimate password strength offline. Never stores or sends the password."""
    pool = 0
    if re.search(r"[a-z]", pw):
        pool += 26
    if re.search(r"[A-Z]", pw):
        pool += 26
    if re.search(r"\d", pw):
        pool += 10
    if re.search(r"[^A-Za-z0-9]", pw):
        pool += 33
    entropy = len(pw) * math.log2(pool) if pool else 0.0
    tips = []

    base = re.sub(r"[\d!@#$%^&*.]+$", "", pw.lower())
    if pw.lower() in COMMON_PASSWORDS or base in COMMON_PASSWORDS:
        tips.append("This is a very common password (or a common word + numbers). Attackers try these first.")
        entropy = min(entropy, 10)
    if re.fullmatch(r"[A-Za-z][a-z]+[^A-Za-z0-9]?\d{1,4}[^A-Za-z0-9]?", pw) or \
            re.fullmatch(r"\d{1,4}[^A-Za-z0-9]?[A-Za-z][a-z]+[^A-Za-z0-9]?", pw):
        tips.append("Name/word + number pattern (like Rahul@1998) - cracking tools try these in minutes.")
        entropy = min(entropy, 30)
    if len(pw) < 12:
        tips.append("Use at least 12 characters - 16+ is much better.")
    if re.search(r"(.)\1{2,}", pw):
        tips.append("Avoid repeated characters like 'aaa' or '111'.")
        entropy -= 10
    if _has_sequence(pw):
        tips.append("Avoid keyboard/number sequences like 'abcd', '1234', 'qwerty'.")
        entropy -= 15
    if re.search(r"(19|20)\d{2}", pw):
        tips.append("Avoid years and dates (birthdays are easy to guess).")
        entropy -= 8
    if pool and pool <= 36:
        tips.append("Mix UPPER, lower, numbers and symbols - or use a long passphrase of 4+ random words.")
    entropy = max(entropy, 0.0)

    if entropy < 28:
        score, label = 0, "Very weak"
    elif entropy < 36:
        score, label = 1, "Weak"
    elif entropy < 60:
        score, label = 2, "Fair"
    elif entropy < 80:
        score, label = 3, "Strong"
    else:
        score, label = 4, "Very strong"

    # Offline fast-hash attack at ~10 billion guesses / second (single GPU rig)
    seconds = (2 ** entropy) / 2 / 1e10
    return {"length": len(pw), "entropy_bits": round(entropy, 1), "score": score,
            "label": label, "crack_time_offline": human_time(seconds), "tips": tips}


def human_time(seconds: float) -> str:
    if seconds < 1:
        return "instantly"
    for unit, size in (("centuries", 3.156e9), ("years", 3.156e7), ("days", 86400),
                       ("hours", 3600), ("minutes", 60), ("seconds", 1)):
        if seconds >= size:
            value = seconds / size
            if unit == "centuries" and value > 1e6:
                return "millions of years+"
            return f"{value:,.0f} {unit}"
    return "instantly"


def pwned_count(pw: str, timeout: int = 10) -> int:
    """Have I Been Pwned range API. Only the first 5 chars of the SHA-1 leave your machine."""
    sha1 = hashlib.sha1(pw.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    req = urllib.request.Request(f"https://api.pwnedpasswords.com/range/{prefix}",
                                 headers={"User-Agent": UA, "Add-Padding": "true"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read().decode("utf-8", "replace")
    for line in body.splitlines():
        h, _, count = line.strip().partition(":")
        if h == suffix:
            return int(count)
    return 0


def cmd_password(args) -> dict:
    pw = args.password if args.password is not None else getpass.getpass("Password (hidden): ")
    result = password_strength(pw)
    if not args.offline:
        try:
            result["breach_count"] = pwned_count(pw)
        except (urllib.error.URLError, OSError) as exc:
            result["breach_count"] = None
            result["breach_error"] = f"Breach check failed: {exc}"
    if args.json:
        return result
    print(c("\n[ Password check ]", "bold"))
    col = ["red", "red", "yellow", "green", "green"][result["score"]]
    print(f"  Strength      : {c(result['label'], col)}  ({result['score']}/4, ~{result['entropy_bits']} bits)")
    print(f"  Length        : {result['length']}")
    print(f"  Offline crack : {result['crack_time_offline']}")
    if "breach_count" in result:
        n = result["breach_count"]
        if n is None:
            print(c(f"  Breach check  : {result['breach_error']}", "yellow"))
        elif n:
            print(c(f"  Breach check  : FOUND in {n:,} leaked passwords - do NOT use it anywhere!", "red"))
        else:
            print(c("  Breach check  : not found in known breaches", "green"))
    for tip in result["tips"]:
        print(f"  - {tip}")
    print(c("  Tip: use a password manager + 2FA on every important account.", "dim"))
    return result


# --------------------------------------------------------------------------- #
# 2. Phishing URL scanner
# --------------------------------------------------------------------------- #

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "ow.ly",
              "shorturl.at", "tiny.cc", "buff.ly", "rebrand.ly", "s.id", "v.gd", "t.ly", "shorturl.gg"}
SUSPICIOUS_TLDS = {"zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "country",
                   "work", "rest", "fit", "support", "icu", "cam", "buzz", "monster", "cyou",
                   "sbs", "cfd", "quest", "lol", "bond", "online", "site", "live", "shop"}
BRANDS = {"paypal", "apple", "icloud", "google", "gmail", "microsoft", "outlook", "office365",
          "amazon", "netflix", "facebook", "instagram", "whatsapp", "telegram", "linkedin",
          "sbi", "onlinesbi", "hdfc", "hdfcbank", "icici", "icicibank", "axisbank", "kotak",
          "paytm", "phonepe", "gpay", "flipkart", "myntra", "airtel", "jio", "irctc", "uidai",
          "aadhaar", "incometax", "epfo", "npci", "bhim", "coinbase", "binance", "metamask"}
KEYWORDS = {"login", "log-in", "signin", "sign-in", "verify", "verification", "update", "secure",
            "account", "kyc", "banking", "confirm", "password", "wallet", "reward", "free",
            "gift", "otp", "refund", "unlock", "suspended", "bonus", "claim", "lucky", "prize"}
# Real brand-owned domains that contain a brand name but are legitimate
OFFICIAL_LABELS = {"microsoftonline", "googleusercontent", "googleapis", "gstatic", "facebookmail",
                   "amazonaws", "amazonpay", "whatsappbrand", "paypalobjects", "icloud-content",
                   "linkedinmobileapp", "flipkartwholesale", "sbicard", "hdfcsec", "icicidirect"}
MULTI_PART_SUFFIXES = {"co.in", "net.in", "org.in", "gov.in", "ac.in", "edu.in", "res.in",
                       "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
                       "co.jp", "com.br", "com.sg", "com.my", "co.za", "com.pk", "com.bd",
                       "github.io", "netlify.app", "vercel.app", "web.app", "firebaseapp.com",
                       "herokuapp.com", "pages.dev", "blogspot.com", "000webhostapp.com"}
FREE_HOSTS = {"github.io", "netlify.app", "vercel.app", "web.app", "firebaseapp.com",
              "herokuapp.com", "pages.dev", "000webhostapp.com", "weebly.com", "wixsite.com",
              "glitch.me", "repl.co", "ngrok.io", "ngrok-free.app", "trycloudflare.com"}


def registered_domain(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_PART_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def analyze_url(raw: str) -> dict:
    """Score a link for phishing signs. Offline - the link is never opened."""
    url = raw.strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "https://" + url  # no scheme given - assume HTTPS, don't penalise
    p = urllib.parse.urlsplit(url)
    host = (p.hostname or "").lower()
    findings = []

    def add(points: int, msg: str):
        findings.append({"points": points, "reason": msg})

    if p.scheme == "http":
        add(10, "Not using HTTPS - data is sent unencrypted.")
    try:
        ipaddress.ip_address(host)
        add(30, "Uses a raw IP address instead of a domain name.")
        is_ip = True
    except ValueError:
        is_ip = False
    if "@" in p.netloc:
        add(30, "Contains '@' in the address - the real site is the part AFTER the '@'.")
    if "xn--" in host:
        add(25, "Punycode domain (xn--) - may imitate a real brand using look-alike letters.")
    if any(ord(ch) > 127 for ch in raw):
        add(20, "Contains non-English (Unicode) characters - possible look-alike (homograph) trick.")
    if p.port and p.port not in (80, 443):
        add(10, f"Uses an unusual port ({p.port}).")

    if host and not is_ip:
        reg = registered_domain(host)
        tld = host.rsplit(".", 1)[-1]
        labels = host.split(".")
        if tld in SUSPICIOUS_TLDS:
            add(15, f"Domain ends in '.{tld}', a TLD often abused by scammers.")
        if reg in SHORTENERS or host in SHORTENERS:
            add(15, "URL shortener - hides the real destination. Expand it before clicking.")
        if any(host == h or host.endswith("." + h) for h in FREE_HOSTS):
            add(15, "Hosted on a free hosting/tunnel service - real banks and brands don't use these for login.")
        if len(labels) - len(reg.split(".")) >= 3:
            add(10, "Too many sub-domains - used to push the real domain out of view.")
        if host.count("-") >= 3:
            add(10, "Many hyphens in the domain (e.g. secure-login-verify-bank).")
        reg_label = reg.split(".")[0]
        tokens = re.split(r"[.\-_]", host)
        hits = [] if reg_label in BRANDS or reg_label in OFFICIAL_LABELS else \
            [b for b in BRANDS if any(t == b or t.startswith(b) for t in tokens)]
        if hits:
            add(30, f"Mentions brand '{hits[0]}' but the real domain is '{reg}' - classic impersonation.")
        if re.search(r"\d", reg_label) and re.search(r"[a-z]", reg_label) and \
                any(b in reg_label.replace("0", "o").replace("1", "l").replace("3", "e") for b in BRANDS):
            add(25, f"Digits swapped for letters in '{reg_label}' (e.g. paypa1, g00gle).")

    full = url.lower()
    kw = sorted({k for k in KEYWORDS if k in full})
    if kw:
        add(min(5 * len(kw), 15), "Urgency / login words in the link: " + ", ".join(kw[:5]) + ".")
    if len(url) > 100:
        add(5, f"Very long URL ({len(url)} chars).")
    if re.search(r"[?&](url|redirect|next|goto|target|dest|continue)=https?", full) or "//" in p.path:
        add(10, "Contains a redirect to another site.")
    if re.search(r"\.(exe|apk|scr|bat|msi|js|vbs|jar|zip|rar|iso)(\?|$)", p.path.lower()):
        add(20, "Link downloads an executable/archive file (.apk, .exe, .zip ...).")

    score = min(sum(f["points"] for f in findings), 100)
    level = "HIGH" if score >= 50 else "MEDIUM" if score >= 25 else "LOW"
    return {"url": raw, "host": host, "score": score, "risk": level, "findings": findings}


def cmd_url(args) -> list:
    results = [analyze_url(u) for u in args.urls]
    if args.json:
        return results
    for r in results:
        print(c(f"\n[ URL scan ] {r['url']}", "bold"))
        print(f"  Risk  : {c(r['risk'], level_color(r['risk']))}  (score {r['score']}/100)")
        for f in r["findings"]:
            print(f"  +{f['points']:<3} {f['reason']}")
        if not r["findings"]:
            print("  No common phishing signs found. Still be careful with links you did not expect.")
    print(c("\n  Heuristic check only. When in doubt, type the site address yourself.", "dim"))
    return results


# --------------------------------------------------------------------------- #
# 3. File hash + verify, 4. Hash identifier
# --------------------------------------------------------------------------- #

def hash_file(path: str, algos=("md5", "sha1", "sha256", "sha512")) -> dict:
    hs = {a: hashlib.new(a) for a in algos}
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            for h in hs.values():
                h.update(chunk)
    return {a: h.hexdigest() for a, h in hs.items()}


def cmd_hash(args) -> dict:
    out = {}
    for path in args.files:
        digests = hash_file(path)
        entry = {"file": path, "size": os.path.getsize(path), "hashes": digests}
        if args.expected:
            exp = args.expected.strip().lower()
            match = next((a for a, d in digests.items() if d == exp), None)
            entry["verified"] = bool(match)
            entry["matched_algorithm"] = match
        out[path] = entry
        if not args.json:
            print(c(f"\n[ File hash ] {path}  ({entry['size']:,} bytes)", "bold"))
            for a, d in digests.items():
                print(f"  {a.upper():<7}: {d}")
            if args.expected:
                if entry["verified"]:
                    print(c(f"  VERIFIED - matches expected {match.upper()} checksum.", "green"))
                else:
                    print(c("  MISMATCH - file is corrupted or tampered. Do not run it!", "red"))
    return out


HASH_PATTERNS = [
    (r"^\$2[abxy]\$\d{2}\$[./A-Za-z0-9]{53}$", ["bcrypt"]),
    (r"^\$argon2(id|i|d)\$", ["Argon2"]),
    (r"^\$y\$", ["yescrypt (modern Linux /etc/shadow)"]),
    (r"^\$6\$", ["SHA-512 crypt (Linux /etc/shadow)"]),
    (r"^\$5\$", ["SHA-256 crypt (Linux /etc/shadow)"]),
    (r"^\$1\$", ["MD5 crypt (old Linux/Cisco)"]),
    (r"^\$apr1\$", ["Apache MD5 (htpasswd)"]),
    (r"^pbkdf2_sha256\$", ["Django PBKDF2-SHA256"]),
    (r"^\*[A-F0-9]{40}$", ["MySQL 4.1+ (SHA-1 x2)"]),
    (r"^[a-f0-9]{32}$", ["MD5", "NTLM", "MD4"]),
    (r"^[a-f0-9]{40}$", ["SHA-1", "RIPEMD-160"]),
    (r"^[a-f0-9]{56}$", ["SHA-224", "SHA3-224"]),
    (r"^[a-f0-9]{64}$", ["SHA-256", "SHA3-256", "BLAKE2s"]),
    (r"^[a-f0-9]{96}$", ["SHA-384", "SHA3-384"]),
    (r"^[a-f0-9]{128}$", ["SHA-512", "SHA3-512", "BLAKE2b", "Whirlpool"]),
    (r"^[a-f0-9]{8}$", ["CRC32", "Adler-32"]),
    (r"^[a-f0-9]{16}$", ["MySQL < 4.1", "Half MD5"]),
]


def identify_hash(h: str) -> list:
    h = h.strip()
    for pattern, names in HASH_PATTERNS:
        if re.match(pattern, h, re.IGNORECASE):
            return names
    return []


def cmd_identify(args) -> dict:
    out = {h: identify_hash(h) for h in args.hashes}
    if not args.json:
        for h, names in out.items():
            print(c(f"\n[ Hash identify ] {h[:70]}{'...' if len(h) > 70 else ''}", "bold"))
            print("  Possible: " + (", ".join(names) if names else "unknown format"))
    return out


# --------------------------------------------------------------------------- #
# 5. Website security headers + TLS
# --------------------------------------------------------------------------- #

SECURITY_HEADERS = {
    "strict-transport-security": ("HSTS forces browsers to always use HTTPS.", 20),
    "content-security-policy": ("CSP blocks most XSS and code-injection attacks.", 20),
    "x-frame-options": ("Stops clickjacking (site loaded in a hidden frame).", 10),
    "x-content-type-options": ("Set to 'nosniff' to stop MIME-type confusion.", 10),
    "referrer-policy": ("Controls how much URL data leaks to other sites.", 10),
    "permissions-policy": ("Restricts camera, mic, location and other browser features.", 10),
}
LEAKY_HEADERS = ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"]


def tls_info(host: str, port: int = 443, timeout: int = 10) -> dict:
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ss:
            cert = ss.getpeercert()
            version = ss.version()
    not_after = dt.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
    issuer = dict(x[0] for x in cert.get("issuer", []))
    return {"tls_version": version, "issuer": issuer.get("organizationName", issuer.get("commonName", "?")),
            "expires": not_after.date().isoformat(),
            "days_left": (not_after - dt.datetime.now(dt.timezone.utc)).days}


def analyze_headers(headers: dict, cookies: list) -> dict:
    """Grade a dict of lower-case response headers. Separated for testing."""
    checks, score = [], 0
    for name, (why, pts) in SECURITY_HEADERS.items():
        val = headers.get(name)
        if val:
            status = "PASS"
            if name == "x-content-type-options" and val.lower() != "nosniff":
                status = "WARN"
            elif name == "strict-transport-security":
                m = re.search(r"max-age=(\d+)", val)
                if not m or int(m.group(1)) < 15552000:
                    status = "WARN"
            elif name == "content-security-policy" and ("'unsafe-inline'" in val and "script-src" in val):
                status = "WARN"
            score += pts if status == "PASS" else pts // 2
            checks.append({"check": name, "status": status, "value": val[:120], "why": why})
        else:
            if name == "x-frame-options" and "frame-ancestors" in headers.get("content-security-policy", ""):
                score += pts
                checks.append({"check": name, "status": "PASS", "value": "(via CSP frame-ancestors)", "why": why})
                continue
            checks.append({"check": name, "status": "FAIL", "value": "missing", "why": why})
    for name in LEAKY_HEADERS:
        val = headers.get(name)
        if val and (name != "server" or re.search(r"\d", val)):
            score -= 5
            checks.append({"check": name, "status": "WARN", "value": val,
                           "why": "Reveals software/version - helps attackers find known exploits."})
    for ck in cookies:
        low = ck.lower()
        cname = ck.split("=", 1)[0].strip()
        missing = [f for f in ("secure", "httponly", "samesite") if f not in low]
        if missing:
            checks.append({"check": f"cookie {cname}", "status": "WARN", "value": "missing " + ", ".join(missing),
                           "why": "Cookies should be Secure, HttpOnly and SameSite to resist theft and CSRF."})
    score = max(0, min(score, 80)) * 100 // 80
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 55 else "D" if score >= 35 else "F"
    return {"score": score, "grade": grade, "checks": checks}


def cmd_headers(args) -> dict:
    url = args.url if "://" in args.url else "https://" + args.url
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        resp = urllib.request.urlopen(req, timeout=15)
        status, final, hdrs = resp.status, resp.geturl(), resp.headers
    except urllib.error.HTTPError as e:
        status, final, hdrs = e.code, e.geturl(), e.headers
    headers = {k.lower(): v for k, v in hdrs.items()}
    cookies = hdrs.get_all("Set-Cookie") or []
    result = {"url": url, "final_url": final, "status": status, **analyze_headers(headers, cookies)}
    host = urllib.parse.urlsplit(final).hostname
    if urllib.parse.urlsplit(final).scheme == "https" and host:
        try:
            result["tls"] = tls_info(host)
        except (OSError, ssl.SSLError, ValueError) as exc:
            result["tls"] = {"error": str(exc)}
    else:
        result["tls"] = {"error": "Site does not end on HTTPS."}
    if args.json:
        return result
    print(c(f"\n[ Website security ] {final}  (HTTP {status})", "bold"))
    gcol = "green" if result["grade"] in "AB" else "yellow" if result["grade"] == "C" else "red"
    print(f"  Grade : {c(result['grade'], gcol)}  ({result['score']}/100)")
    for ch in result["checks"]:
        print(f"  [{c(ch['status'], level_color(ch['status'])):<4}] {ch['check']:<28} {ch['value'][:60]}")
        if ch["status"] != "PASS":
            print(c(f"         {ch['why']}", "dim"))
    t = result["tls"]
    if "error" in t:
        print(c(f"  TLS   : {t['error']}", "red"))
    else:
        col = "red" if t["days_left"] < 15 else "yellow" if t["days_left"] < 30 else "green"
        print(f"  TLS   : {t['tls_version']}, issuer {t['issuer']}, expires {t['expires']} "
              f"({c(str(t['days_left']) + ' days left', col)})")
    return result


# --------------------------------------------------------------------------- #
# 6. Email header analyzer
# --------------------------------------------------------------------------- #

INTERNAL_NETS = [ipaddress.ip_network(n) for n in
                 ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10")]


def _domain(addr: str) -> str:
    m = re.search(r"@([A-Za-z0-9.-]+)", addr or "")
    return m.group(1).lower().rstrip(".") if m else ""


def analyze_email_headers(raw: str) -> dict:
    msg = email.message_from_string(raw, policy=email.policy.compat32)
    frm, rp, rt = msg.get("From", ""), msg.get("Return-Path", ""), msg.get("Reply-To", "")
    auth = " ".join(msg.get_all("Authentication-Results") or []) + " " + \
        " ".join(msg.get_all("ARC-Authentication-Results") or [])
    received = msg.get_all("Received") or []
    results = {}
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{mech}=(\w+)", auth, re.IGNORECASE)
        results[mech] = m.group(1).lower() if m else "none"
    if results["spf"] == "none":
        rs = msg.get("Received-SPF", "")
        if rs:
            results["spf"] = rs.split()[0].lower()
    ips = []
    for hop in received:
        for ip in re.findall(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", hop):
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if not any(addr in net for net in INTERNAL_NETS):
                ips.append(ip)
    origin_ip = ips[-1] if ips else None

    flags = []
    fd, rpd, rtd = _domain(frm), _domain(rp), _domain(rt)
    for mech, val in results.items():
        if val in ("fail", "softfail", "permerror"):
            flags.append({"level": "HIGH", "reason": f"{mech.upper()} = {val} - sender may be forged."})
        elif val in ("none", "neutral", "temperror"):
            flags.append({"level": "MEDIUM", "reason": f"{mech.upper()} result is '{val}' - not verified."})
    if fd and rtd and registered_domain(fd) != registered_domain(rtd):
        flags.append({"level": "HIGH", "reason": f"Reply-To ({rtd}) differs from From ({fd}) - replies go to someone else."})
    if fd and rpd and registered_domain(fd) != registered_domain(rpd):
        flags.append({"level": "MEDIUM", "reason": f"Return-Path ({rpd}) differs from From ({fd})."})
    name_tokens = re.findall(r"[a-z0-9]+", frm.split("<")[0].lower())
    from_label = registered_domain(fd).split(".")[0] if fd else ""
    hit = None if from_label in BRANDS or from_label in OFFICIAL_LABELS else \
        next((b for b in BRANDS if b in name_tokens), None)
    if hit:
        flags.append({"level": "HIGH", "reason": f"Display name mentions '{hit}' but the address is @{fd}."})
    risk = "HIGH" if any(f["level"] == "HIGH" for f in flags) else "MEDIUM" if flags else "LOW"
    return {"from": frm, "return_path": rp, "reply_to": rt, "subject": msg.get("Subject", ""),
            "date": msg.get("Date", ""), "auth": results, "hops": len(received),
            "origin_ip": origin_ip, "risk": risk, "flags": flags}


def cmd_email(args) -> dict:
    raw = sys.stdin.read() if args.file == "-" else open(args.file, encoding="utf-8", errors="replace").read()
    r = analyze_email_headers(raw)
    if args.json:
        return r
    print(c("\n[ Email header analysis ]", "bold"))
    for k in ("from", "reply_to", "return_path", "subject", "date"):
        if r[k]:
            print(f"  {k.replace('_', '-').title():<12}: {r[k][:90]}")
    print("  Auth        : " + "  ".join(
        f"{m.upper()}={c(v, 'green' if v == 'pass' else 'red' if v in ('fail', 'softfail') else 'yellow')}"
        for m, v in r["auth"].items()))
    print(f"  Hops        : {r['hops']}   Origin IP: {r['origin_ip'] or 'unknown'}")
    print(f"  Risk        : {c(r['risk'], level_color(r['risk']))}")
    for f in r["flags"]:
        print(f"  [{c(f['level'], level_color(f['level']))}] {f['reason']}")
    return r


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cybercheck",
        description="CyberCheck - free open-source cybersecurity toolkit by UnixDroid.",
        epilog="Examples:\n"
               "  python3 cybercheck.py password\n"
               "  python3 cybercheck.py url http://paypa1-login.xyz/verify\n"
               "  python3 cybercheck.py hash ubuntu.iso --expected <sha256>\n"
               "  python3 cybercheck.py identify 5f4dcc3b5aa765d61d8327deb882cf99\n"
               "  python3 cybercheck.py headers example.com\n"
               "  python3 cybercheck.py email suspicious.eml",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=f"CyberCheck {__version__}")
    p.add_argument("--json", action="store_true", help="machine-readable JSON output")
    p.add_argument("--no-banner", action="store_true", help="hide the ASCII banner")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("password", help="password strength + data-breach check")
    s.add_argument("password", nargs="?", help="password (omit to type it hidden - recommended)")
    s.add_argument("--offline", action="store_true", help="skip the Have I Been Pwned lookup")
    s.set_defaults(func=cmd_password)

    s = sub.add_parser("url", help="scan links for phishing signs (offline)")
    s.add_argument("urls", nargs="+")
    s.set_defaults(func=cmd_url)

    s = sub.add_parser("hash", help="hash files and verify a checksum")
    s.add_argument("files", nargs="+")
    s.add_argument("--expected", "-e", help="expected MD5/SHA-1/SHA-256/SHA-512 checksum")
    s.set_defaults(func=cmd_hash)

    s = sub.add_parser("identify", help="identify a hash type")
    s.add_argument("hashes", nargs="+")
    s.set_defaults(func=cmd_identify)

    s = sub.add_parser("headers", help="website security headers + TLS certificate")
    s.add_argument("url")
    s.set_defaults(func=cmd_headers)

    s = sub.add_parser("email", help="analyze raw email headers (.eml file or '-' for stdin)")
    s.add_argument("file")
    s.set_defaults(func=cmd_email)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if not args.json and not args.no_banner:
        banner()
    try:
        result = args.func(args)
    except KeyboardInterrupt:
        print("\nAborted.")
        return 130
    except (OSError, urllib.error.URLError, ssl.SSLError) as exc:
        print(c(f"Error: {exc}", "red"), file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
