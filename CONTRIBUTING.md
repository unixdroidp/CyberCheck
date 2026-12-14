# Contributing to CyberCheck

Thanks for helping make the internet a little safer! 🛡️

## Ground rules
- **No dependencies.** `cybercheck.py` must run on a clean Python 3.8+ install, and `index.html` must work as one static file.
- **Defensive only.** No exploit code, credential harvesting, brute-forcing or scanning of third-party systems.
- **Privacy first.** Never send user passwords, files or full URLs to any server.
- Keep the web version (`index.html`) and the CLI (`cybercheck.py`) giving the same results for shared checks.

## How to contribute
1. Fork the repo and create a branch: `git checkout -b feature/qr-phishing`
2. Make your change and add a test in `tests/test_cybercheck.py`
3. Run the tests: `python3 -m unittest discover -s tests -v`
4. Commit with a clear message and open a Pull Request

## Good first issues
- Add more Indian/global brand names or scam keywords to the phishing scanner
- Add new hash formats to the identifier
- Translate the web UI into Hindi
- Improve false-positive handling (legit domains flagged as risky)

Found a false positive or a phishing link the scanner missed? Open an issue with the (defanged) URL, e.g. `hxxp://example[.]xyz`.
