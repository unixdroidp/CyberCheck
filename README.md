<div align="center">

# 🛡️ CyberCheck — Free Open-Source Cybersecurity Toolkit

**Password breach checker · Phishing link scanner · File hash verifier · Hash identifier · Email header analyzer · Website security header & SSL checker**

[![Live Demo](https://img.shields.io/badge/Live%20Demo-Open%20in%20browser-ff2d3d?style=for-the-badge)](https://unixdroidp.github.io/CyberCheck/)
[![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](#-install-in-30-seconds)
[![License: MIT](https://img.shields.io/badge/License-MIT-22c55e?style=for-the-badge)](LICENSE)
[![Zero dependencies](https://img.shields.io/badge/pip%20install-not%20needed-111?style=for-the-badge)](#-install-in-30-seconds)

[**🌐 Use it online**](https://unixdroidp.github.io/CyberCheck/) · [Install](#-install-in-30-seconds) · [Usage](#-usage) · [FAQ](#-faq) · [Contribute](CONTRIBUTING.md)

</div>

**CyberCheck** is a free cybersecurity tool for everyone — students, families, small businesses, ethical hackers and SOC analysts. It answers the everyday security questions people actually have:

- *"Was my password leaked in a data breach?"*
- *"Is this SMS / WhatsApp link a phishing scam?"*
- *"Is the file I downloaded genuine or tampered?"*
- *"What kind of hash is this?"*
- *"Is this email really from my bank?"*
- *"Is my website configured securely?"*

Use it **in the browser** (nothing to install) or **clone it** and run it from the terminal on Kali Linux, Ubuntu, Windows, macOS or Android (Termux). Written in pure Python — **no `pip install`, no API keys, no account**.

## ✨ Features

| Tool | What it does | Web | CLI |
|---|---|:---:|:---:|
| 🔑 **Password breach checker** | Strength score, crack-time estimate and a [Have I Been Pwned](https://haveibeenpwned.com/Passwords) lookup using k-anonymity (your password never leaves your device) | ✅ | ✅ |
| 🎣 **Phishing link scanner** | 15+ heuristics: fake brand domains (SBI, HDFC, PayPal, Paytm…), look-alike/punycode letters, raw IPs, `@` tricks, URL shorteners, risky TLDs, free-hosting phishing kits, APK downloads | ✅ | ✅ |
| 📦 **File hash verifier** | MD5, SHA-1, SHA-256, SHA-512 checksums and one-step verification against the official checksum | ✅ | ✅ |
| #️⃣ **Hash identifier** | Detects MD5, NTLM, SHA-1/256/512, bcrypt, Argon2, yescrypt, Linux `/etc/shadow` crypt and more | ✅ | ✅ |
| ✉️ **Email header analyzer** | SPF, DKIM and DMARC results, Reply-To / Return-Path mismatch, fake brand display names, originating IP | ✅ | ✅ |
| 🌐 **Website security headers & SSL** | Grades HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, cookie flags, version leaks and TLS certificate expiry (A–F) | — | ✅ |

Every command supports `--json` for scripting, SOC automation and SIEM pipelines.

## 🚀 Install in 30 seconds

```bash
git clone https://github.com/unixdroidp/CyberCheck.git
cd CyberCheck
python3 cybercheck.py --help
```

**Android (Termux):** `pkg install python git` and then run the same commands.
**Windows:** install Python from python.org and use `python cybercheck.py ...`.

## 🧰 Usage

```bash
# 1. Password strength + data breach check (password is typed hidden)
python3 cybercheck.py password

# 2. Scan one or more suspicious links (offline, the link is never opened)
python3 cybercheck.py url "http://sbi-kyc-update.netlify.app/login" https://bit.ly/xyz

# 3. Verify a download against the official checksum
python3 cybercheck.py hash kali-linux.iso --expected 3f1c...e9a

# 4. Identify hash types
python3 cybercheck.py identify 5f4dcc3b5aa765d61d8327deb882cf99 '$6$salt$hash...'

# 5. Website security headers + SSL/TLS certificate
python3 cybercheck.py headers example.com

# 6. Analyze a suspicious email (save it as .eml or paste headers via stdin)
python3 cybercheck.py email suspicious.eml
pbpaste | python3 cybercheck.py email -

# JSON output for automation
python3 cybercheck.py --json url https://paypa1-login.top | jq .risk
```

### Example output

```text
[ URL scan ] http://paypal-secure-login.verify-account.xyz/update
  Risk  : HIGH  (score 80/100)
  +10  Not using HTTPS - data is sent unencrypted.
  +15  Domain ends in '.xyz', a TLD often abused by scammers.
  +10  Many hyphens in the domain (e.g. secure-login-verify-bank).
  +30  Mentions brand 'paypal' but the real domain is 'verify-account.xyz' - classic impersonation.
  +15  Urgency / login words in the link: account, login, secure, update, verify.
```

## 🔒 Privacy

- The web version is a single static HTML file — **no server, no analytics, no cookies**.
- Passwords are hashed locally with SHA-1; only the **first 5 characters** of the hash are sent to Have I Been Pwned ([k-anonymity model](https://haveibeenpwned.com/API/v3#PwnedPasswords)). Use `--offline` to skip it.
- Files are hashed on your device and never uploaded.
- Links are analyzed as text and never opened.

## ❓ FAQ

**How do I check if my password was leaked?**
Open the [live tool](https://unixdroidp.github.io/CyberCheck/) or run `python3 cybercheck.py password`. If it shows *LEAKED*, change that password everywhere you use it and turn on two-factor authentication.

**How do I know if a link is a phishing scam?**
Paste it into the phishing link scanner. Red flags include a bank or brand name on the wrong domain (`sbi-kyc.netlify.app`), numbers replacing letters (`paypa1.com`), raw IP addresses, `.apk` downloads and shortened links. Banks never ask for your OTP or UPI PIN through a link.

**How do I verify a SHA-256 checksum?**
Copy the checksum from the official download page and run `python3 cybercheck.py hash file.iso --expected <checksum>`, or drop the file into the web tool.

**Is CyberCheck legal to use?**
Yes — it is a defensive tool. Only run the website header check against sites you own or are allowed to test.

## 🗺️ Roadmap

- [ ] VirusTotal / URLhaus lookup (optional API key)
- [ ] WHOIS domain-age check for phishing links
- [ ] QR-code phishing (quishing) scanner
- [ ] Hindi / Hinglish interface
- [ ] `pip install cybercheck` package

Ideas welcome — open an [issue](https://github.com/unixdroidp/CyberCheck/issues).

## 🤝 Contributing

Pull requests are welcome! Read [CONTRIBUTING.md](CONTRIBUTING.md), run the tests with `python3 -m unittest discover -s tests`, and keep the tool dependency-free. Found a security bug? See [SECURITY.md](SECURITY.md).

## 👨‍💻 Author

**Pushpendra Vishwakarma** — Ethical Hacker, SOC Analyst (CEH v13) and founder of **UnixDroid**, teaching cybersecurity in Hinglish.

[Website](https://unixdroid.com) · [YouTube](https://www.youtube.com/c/unixdroid) · [Instagram @unixdroid.in](https://instagram.com/unixdroid.in) · [LinkedIn](https://www.linkedin.com/in/pushpendra-vishwakarma-0a33a6221/) · [GitHub](https://github.com/unixdroidp)

If CyberCheck helped you, please ⭐ **star the repo** and share it with friends and family — it helps more people stay safe online.

## 📄 License

[MIT](LICENSE) © 2026 Pushpendra Vishwakarma (UnixDroid). For education and defensive use only.

<!-- Keywords: cyber security tool, free cybersecurity toolkit, password leak checker, have i been pwned python, phishing url detector, scam link checker india, sha256 checksum verifier, hash identifier, email header analyzer spf dkim dmarc, security headers checker, ssl certificate expiry checker, kali linux tools, ethical hacking tools, soc analyst tools, blue team tools, unixdroid -->
