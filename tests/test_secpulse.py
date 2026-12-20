"""Unit and security tests for SecPulse (SSRF guard, scoring engine, PDF export, API)."""

from __future__ import annotations

import os
import tempfile
import unittest

os.environ["SECPULSE_DB_PATH"] = os.path.join(tempfile.gettempdir(), "secpulse_test.db")

from fastapi.testclient import TestClient

from app.main import app
from app.pdf_report import render_pdf_bytes
from app.scanner import compute_grade, evaluate_response
from app.security import UnsafeTargetError, normalize_url, validate_public_target
from app.storage import init_db


class TestSecurityGuards(unittest.TestCase):
    def test_blocks_loopback_and_private_ips(self):
        for bad in (
            "http://127.0.0.1",
            "http://localhost:8000",
            "http://10.0.0.1/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://192.168.1.1",
            "http://[::1]/",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(UnsafeTargetError):
                    validate_public_target(bad)

    def test_blocks_non_http_schemes_and_credentials(self):
        for bad in ("file:///etc/passwd", "ftp://example.com", "https://user:pass@example.com"):
            with self.subTest(bad=bad):
                with self.assertRaises(UnsafeTargetError):
                    normalize_url(bad)

    def test_normalizes_bare_domain(self):
        self.assertEqual(normalize_url("example.com"), "https://example.com")


class TestScoringAndPdf(unittest.TestCase):
    def test_strong_site_scores_a_plus(self):
        report = evaluate_response(
            final_url="https://secure.example",
            status_code=200,
            headers={
                "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                "X-Content-Type-Options": "nosniff",
                "Referrer-Policy": "strict-origin-when-cross-origin",
                "Permissions-Policy": "camera=(), microphone=()",
            },
            set_cookies=["sid=abc; Secure; HttpOnly; SameSite=Lax"],
            tls_info={"ok": True, "protocol": "TLSv1.3", "days_left": 90, "issuer": "Let's Encrypt"},
            elapsed_ms=120,
        )
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["grade"], "A+")
        self.assertEqual(report["counts"]["fail"], 0)

        pdf = render_pdf_bytes(report)
        self.assertTrue(pdf.startswith(b"%PDF-"))
        self.assertGreater(len(pdf), 1000)

    def test_weak_site_flags_issues_with_fixes(self):
        report = evaluate_response(
            final_url="http://insecure.example",
            status_code=200,
            headers={
                "Server": "Apache/2.4.51",
                "X-Powered-By": "PHP/7.4.3",
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Credentials": "true",
            },
            set_cookies=["session=12345"],
            tls_info={"ok": False, "error": "Not using HTTPS"},
            elapsed_ms=80,
        )
        self.assertLess(report["score"], 20)
        self.assertEqual(report["grade"], "F")
        self.assertGreaterEqual(report["counts"]["fail"], 8)
        hsts = next(f for f in report["findings"] if f["id"] == "hsts")
        self.assertIn("nginx", hsts["fixes"])
        self.assertIn("fastapi", hsts["fixes"])

    def test_grade_thresholds(self):
        self.assertEqual(compute_grade(95), "A+")
        self.assertEqual(compute_grade(86), "A")
        self.assertEqual(compute_grade(77), "B")
        self.assertEqual(compute_grade(65), "C")
        self.assertEqual(compute_grade(50), "D")
        self.assertEqual(compute_grade(20), "F")


class TestApiEndpoints(unittest.TestCase):
    def setUp(self):
        init_db()
        self.client = TestClient(app)

    def test_health_and_ssrf_rejection(self):
        res = self.client.get("/api/health")
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["status"], "ok")

        ssrf = self.client.post("/api/scan", json={"url": "http://127.0.0.1:8000"})
        self.assertEqual(ssrf.status_code, 400)
        self.assertIn("Blocked", ssrf.json()["detail"])

    def test_scans_list_and_404(self):
        res = self.client.get("/api/scans")
        self.assertEqual(res.status_code, 200)
        self.assertIn("scans", res.json())

        missing = self.client.get("/api/scans/999999")
        self.assertEqual(missing.status_code, 404)


if __name__ == "__main__":
    unittest.main()
