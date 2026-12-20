"""Passive HTTP/TLS security auditor engine for SecPulse."""

from __future__ import annotations

import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import httpx

from app.security import validate_public_target


def compute_grade(score: int) -> str:
    if score >= 93:
        return "A+"
    if score >= 85:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 45:
        return "D"
    return "F"


def inspect_tls(host: str, port: int = 443, timeout: float = 5.0) -> dict[str, Any]:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                protocol = ssock.version() or "Unknown"
                not_after = cert.get("notAfter")
                days_left = None
                if not_after:
                    expires = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                        tzinfo=timezone.utc
                    )
                    days_left = (expires - datetime.now(timezone.utc)).days
                issuer_dict = dict(x[0] for x in cert.get("issuer", [])) if cert else {}
                return {
                    "ok": True,
                    "protocol": protocol,
                    "days_left": days_left,
                    "issuer": issuer_dict.get("organizationName")
                    or issuer_dict.get("commonName")
                    or "Unknown",
                }
    except Exception as exc:
        return {"ok": False, "error": str(exc), "protocol": None, "days_left": None, "issuer": None}


def evaluate_response(
    final_url: str,
    status_code: int,
    headers: dict[str, str],
    set_cookies: list[str],
    tls_info: dict[str, Any],
    elapsed_ms: int,
) -> dict[str, Any]:
    """Pure scoring function (easy to unit-test without network)."""
    h = {k.lower(): v for k, v in headers.items()}
    parsed = urlparse(final_url)
    is_https = parsed.scheme == "https"

    findings: list[dict[str, Any]] = []
    categories: dict[str, dict[str, int]] = {
        "Transport & TLS": {"score": 0, "max": 25},
        "Security Headers": {"score": 0, "max": 35},
        "Cookie Hardening": {"score": 0, "max": 15},
        "CORS Policy": {"score": 0, "max": 15},
        "Info Disclosure": {"score": 0, "max": 10},
    }

    def add(
        category: str,
        check_id: str,
        title: str,
        status: str,
        points: int,
        max_points: int,
        detail: str,
        fixes: dict[str, str] | None = None,
    ) -> None:
        categories[category]["score"] += points
        findings.append(
            {
                "id": check_id,
                "category": category,
                "title": title,
                "status": status,  # pass | warn | fail
                "points": points,
                "max_points": max_points,
                "detail": detail,
                "fixes": fixes or {},
            }
        )

    # 1. Transport & TLS (25 pts)
    if is_https:
        add("Transport & TLS", "https", "HTTPS Active", "pass", 15, 15, f"Final response served over HTTPS ({final_url}).")
    else:
        add(
            "Transport & TLS",
            "https",
            "HTTPS Missing",
            "fail",
            0,
            15,
            "Site served over plaintext HTTP; traffic can be intercepted or modified.",
            fixes={
                "nginx": "server {\n    listen 80;\n    return 301 https://$host$request_uri;\n}",
                "fastapi": "from fastapi.middleware.httpsredirect import HTTPSRedirectMiddleware\napp.add_middleware(HTTPSRedirectMiddleware)",
                "express": "app.use((req, res, next) => req.secure ? next() : res.redirect(301, `https://${req.headers.host}${req.url}`));",
            },
        )

    if tls_info.get("ok"):
        proto = tls_info.get("protocol", "Unknown")
        days = tls_info.get("days_left")
        if days is not None and days < 14:
            add("Transport & TLS", "tls_cert", "TLS Certificate Expiring Soon", "warn", 5, 10, f"{proto}, issuer {tls_info.get('issuer')}, expires in {days} days.")
        else:
            add("Transport & TLS", "tls_cert", "Valid TLS Certificate", "pass", 10, 10, f"{proto}, issuer {tls_info.get('issuer')}, {days} days remaining.")
    else:
        add("Transport & TLS", "tls_cert", "TLS Handshake Failed", "fail", 0, 10, tls_info.get("error") or "Could not verify TLS certificate.")

    # 2. Security Headers (35 pts)
    header_specs = [
        (
            "hsts",
            "Strict-Transport-Security (HSTS)",
            "strict-transport-security",
            8,
            "Enforces HTTPS on future browser visits to block downgrade attacks.",
            {
                "nginx": 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
                "fastapi": 'response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"',
                "express": 'res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");',
            },
        ),
        (
            "csp",
            "Content-Security-Policy (CSP)",
            "content-security-policy",
            10,
            "Restricts script and resource origins to mitigate XSS.",
            {
                "nginx": "add_header Content-Security-Policy \"default-src 'self'; object-src 'none'; base-uri 'self'\" always;",
                "fastapi": "response.headers[\"Content-Security-Policy\"] = \"default-src 'self'; object-src 'none'\"",
                "express": "res.setHeader(\"Content-Security-Policy\", \"default-src 'self'; object-src 'none'\");",
            },
        ),
        (
            "xfo",
            "Clickjacking Protection (X-Frame-Options / frame-ancestors)",
            "x-frame-options",
            5,
            "Prevents your site from being embedded inside malicious iframes.",
            {
                "nginx": 'add_header X-Frame-Options "DENY" always;',
                "fastapi": 'response.headers["X-Frame-Options"] = "DENY"',
                "express": 'res.setHeader("X-Frame-Options", "DENY");',
            },
        ),
        (
            "xcto",
            "X-Content-Type-Options",
            "x-content-type-options",
            5,
            "Disables MIME-type sniffing by browsers.",
            {
                "nginx": 'add_header X-Content-Type-Options "nosniff" always;',
                "fastapi": 'response.headers["X-Content-Type-Options"] = "nosniff"',
                "express": 'res.setHeader("X-Content-Type-Options", "nosniff");',
            },
        ),
        (
            "referrer",
            "Referrer-Policy",
            "referrer-policy",
            4,
            "Controls how much URL information leaks in Referer headers.",
            {
                "nginx": 'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
                "fastapi": 'response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"',
                "express": 'res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");',
            },
        ),
        (
            "permissions",
            "Permissions-Policy",
            "permissions-policy",
            3,
            "Limits browser APIs (camera, microphone, geolocation) from untrusted scripts.",
            {
                "nginx": 'add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;',
                "fastapi": 'response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"',
                "express": 'res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");',
            },
        ),
    ]

    csp_val = h.get("content-security-policy", "")
    for cid, title, hname, pts, desc, fixes in header_specs:
        val = h.get(hname)
        if cid == "xfo" and not val and "frame-ancestors" in csp_val.lower():
            add("Security Headers", cid, title, "pass", pts, pts, "Protected via CSP frame-ancestors directive.")
            continue
        if val:
            if cid == "xcto" and val.strip().lower() != "nosniff":
                add("Security Headers", cid, title, "warn", pts // 2, pts, f"Unexpected value '{val}' (expected 'nosniff').", fixes)
            elif cid == "csp" and "unsafe-inline" in val.lower() and "unsafe-eval" in val.lower():
                add("Security Headers", cid, title, "warn", pts // 2, pts, "CSP present but allows both unsafe-inline and unsafe-eval.", fixes)
            else:
                preview = val if len(val) <= 90 else val[:87] + "..."
                add("Security Headers", cid, title, "pass", pts, pts, f"Configured: {preview}")
        else:
            add("Security Headers", cid, title, "fail", 0, pts, f"Missing header. {desc}", fixes)

    # 3. Cookie Hardening (15 pts)
    if not set_cookies:
        add("Cookie Hardening", "cookies", "Session Cookie Flags", "pass", 15, 15, "No Set-Cookie headers emitted on this response.")
    else:
        weak = []
        for raw_cookie in set_cookies:
            low = raw_cookie.lower()
            name = raw_cookie.split("=", 1)[0].strip()
            missing = []
            if "secure" not in low:
                missing.append("Secure")
            if "httponly" not in low:
                missing.append("HttpOnly")
            if "samesite" not in low:
                missing.append("SameSite")
            if missing:
                weak.append(f"{name} (missing {', '.join(missing)})")
        if not weak:
            add("Cookie Hardening", "cookies", "Session Cookie Flags", "pass", 15, 15, f"All {len(set_cookies)} cookie(s) set Secure, HttpOnly, and SameSite.")
        else:
            add(
                "Cookie Hardening",
                "cookies",
                "Weak Cookie Attributes",
                "warn" if len(weak) < len(set_cookies) else "fail",
                5 if len(weak) < len(set_cookies) else 0,
                15,
                "Cookies missing hardening flags: " + "; ".join(weak[:3]),
                fixes={
                    "fastapi": 'response.set_cookie("session", token, httponly=True, secure=True, samesite="lax")',
                    "express": 'res.cookie("session", token, { httpOnly: true, secure: true, sameSite: "lax" });',
                    "nginx": 'proxy_cookie_flags ~ secure httponly samesite=lax;',
                },
            )

    # 4. CORS Policy (15 pts)
    acao = h.get("access-control-allow-origin", "").strip()
    acac = h.get("access-control-allow-credentials", "").strip().lower()
    if acao == "*" and acac == "true":
        add(
            "CORS Policy",
            "cors",
            "Dangerous Wildcard CORS with Credentials",
            "fail",
            0,
            15,
            "Access-Control-Allow-Origin is '*' while Allow-Credentials is true.",
            fixes={
                "fastapi": 'app.add_middleware(CORSMiddleware, allow_origins=["https://app.yourdomain.com"], allow_credentials=True)',
                "express": 'app.use(cors({ origin: ["https://app.yourdomain.com"], credentials: true }));',
                "nginx": 'add_header Access-Control-Allow-Origin "https://app.yourdomain.com" always;',
            },
        )
    elif acao == "*":
        add("CORS Policy", "cors", "Wildcard CORS Header", "warn", 10, 15, "Access-Control-Allow-Origin is '*'. Acceptable for public APIs, review if endpoint serves private data.")
    else:
        detail = f"Restricted CORS origin: {acao}" if acao else "No permissive wildcard CORS header exposed."
        add("CORS Policy", "cors", "CORS Origin Restriction", "pass", 15, 15, detail)

    # 5. Information Disclosure (10 pts)
    leaks = []
    for leak_h in ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
        if leak_h in h:
            leaks.append(f"{leak_h}: {h[leak_h]}")
    server_val = h.get("server", "")
    if server_val and any(ch.isdigit() for ch in server_val):
        leaks.append(f"server: {server_val}")

    if not leaks:
        add("Info Disclosure", "fingerprint", "Server Fingerprinting Minimized", "pass", 10, 10, "No detailed framework or version banners leaked in response headers.")
    else:
        add(
            "Info Disclosure",
            "fingerprint",
            "Server / Framework Banner Exposed",
            "warn",
            4,
            10,
            "Exposed headers reveal stack versions: " + ", ".join(leaks),
            fixes={
                "nginx": "server_tokens off;\nproxy_hide_header X-Powered-By;",
                "express": 'app.disable("x-powered-by");',
                "fastapi": "# Run uvicorn with --no-server-header\nuvicorn app.main:app --no-server-header",
            },
        )

    total_score = sum(c["score"] for c in categories.values())
    counts = {
        "pass": sum(1 for f in findings if f["status"] == "pass"),
        "warn": sum(1 for f in findings if f["status"] == "warn"),
        "fail": sum(1 for f in findings if f["status"] == "fail"),
    }

    return {
        "url": final_url,
        "domain": parsed.hostname or "",
        "status_code": status_code,
        "elapsed_ms": elapsed_ms,
        "score": total_score,
        "grade": compute_grade(total_score),
        "counts": counts,
        "categories": [
            {"name": name, "score": v["score"], "max": v["max"]} for name, v in categories.items()
        ],
        "tls": tls_info,
        "findings": findings,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
    }


async def run_audit(raw_url: str) -> dict[str, Any]:
    target_url, host, _ = validate_public_target(raw_url)
    start = time.perf_counter()

    async with httpx.AsyncClient(
        follow_redirects=True,
        max_redirects=5,
        timeout=httpx.Timeout(10.0),
        headers={"User-Agent": "SecPulse-Auditor/1.0 (+https://github.com/Mandra0)"},
    ) as client:
        resp = await client.get(target_url)

    elapsed_ms = int((time.perf_counter() - start) * 1000)
    final_url = str(resp.url)
    final_parsed = urlparse(final_url)
    final_host = final_parsed.hostname or host

    # Re-validate final redirect destination against SSRF
    validate_public_target(final_url)

    tls_info = (
        inspect_tls(final_host, final_parsed.port or 443)
        if final_parsed.scheme == "https"
        else {"ok": False, "error": "Not using HTTPS"}
    )

    set_cookies = resp.headers.get_list("set-cookie")
    headers_dict = dict(resp.headers.items())
    return evaluate_response(
        final_url=final_url,
        status_code=resp.status_code,
        headers=headers_dict,
        set_cookies=set_cookies,
        tls_info=tls_info,
        elapsed_ms=elapsed_ms,
    )
