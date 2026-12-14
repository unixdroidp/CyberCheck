import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import cybercheck as cc  # noqa: E402


class TestPassword(unittest.TestCase):
    def test_common_password_is_very_weak(self):
        self.assertEqual(cc.password_strength("password123")["score"], 0)

    def test_long_random_is_strong(self):
        self.assertGreaterEqual(cc.password_strength("k7#Vq!2mZr$9xLp@Wd4")["score"], 3)

    def test_sequence_flagged(self):
        tips = " ".join(cc.password_strength("abcd1234XYZ!")["tips"])
        self.assertIn("sequences", tips)


class TestUrl(unittest.TestCase):
    def test_legit_site_low(self):
        for u in ("https://www.google.com", "https://accounts.google.com/signin",
                  "https://onlinesbi.sbi", "https://www.hdfcbank.com", "github.com/unixdroidp"):
            self.assertEqual(cc.analyze_url(u)["risk"], "LOW", u)

    def test_brand_impersonation_high(self):
        r = cc.analyze_url("http://paypal-secure-login.verify-account.xyz/update")
        self.assertEqual(r["risk"], "HIGH")

    def test_ip_and_at_sign(self):
        self.assertEqual(cc.analyze_url("http://google.com@185.12.4.9/login")["risk"], "HIGH")

    def test_digit_swap(self):
        self.assertGreaterEqual(cc.analyze_url("https://paypa1.com/signin")["score"], 25)

    def test_no_false_positive_on_substring(self):
        self.assertEqual(cc.analyze_url("https://pineapple.com")["risk"], "LOW")

    def test_shortener_and_apk(self):
        self.assertGreaterEqual(cc.analyze_url("https://bit.ly/abc")["score"], 15)
        self.assertGreaterEqual(cc.analyze_url("https://free-reward.top/kyc-update.apk")["score"], 50)


class TestHash(unittest.TestCase):
    def test_identify(self):
        self.assertIn("MD5", cc.identify_hash("5f4dcc3b5aa765d61d8327deb882cf99"))
        self.assertIn("SHA-256", cc.identify_hash("a" * 64))
        self.assertEqual(cc.identify_hash("$2b$12$" + "a" * 53), ["bcrypt"])
        self.assertEqual(cc.identify_hash("nothash"), [])

    def test_hash_file(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"hello")
        try:
            self.assertEqual(cc.hash_file(f.name)["sha256"],
                             "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
        finally:
            os.unlink(f.name)


class TestHeaders(unittest.TestCase):
    def test_good_headers_grade_a(self):
        h = {"strict-transport-security": "max-age=31536000; includeSubDomains",
             "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
             "x-content-type-options": "nosniff", "referrer-policy": "no-referrer",
             "permissions-policy": "camera=()", "server": "nginx"}
        self.assertEqual(cc.analyze_headers(h, [])["grade"], "A")

    def test_empty_headers_grade_f(self):
        r = cc.analyze_headers({"x-powered-by": "PHP/7.2.1"}, ["sid=1; Path=/"])
        self.assertEqual(r["grade"], "F")
        self.assertTrue(any(ch["check"].startswith("cookie") for ch in r["checks"]))


class TestEmail(unittest.TestCase):
    PHISH = (
        "Received: from mail.evil.top (mail.evil.top [203.0.113.50]) by mx.google.com\n"
        "Authentication-Results: mx.google.com; spf=fail smtp.mailfrom=evil.top; dkim=none; dmarc=fail\n"
        "From: \"SBI Bank\" <alerts@sbi-kyc-update.top>\n"
        "Reply-To: helpdesk@gmail.com\n"
        "Return-Path: <bounce@evil.top>\n"
        "Subject: Your account will be blocked\n\nbody\n")

    def test_phishing_email_high(self):
        r = cc.analyze_email_headers(self.PHISH)
        self.assertEqual(r["risk"], "HIGH")
        self.assertEqual(r["auth"]["spf"], "fail")
        self.assertEqual(r["origin_ip"], "203.0.113.50")

    def test_clean_email_low(self):
        raw = ("Authentication-Results: mx; spf=pass; dkim=pass; dmarc=pass\n"
               "From: GitHub <noreply@github.com>\nReturn-Path: <bounce@github.com>\n\nhi\n")
        self.assertEqual(cc.analyze_email_headers(raw)["risk"], "LOW")


if __name__ == "__main__":
    unittest.main()
