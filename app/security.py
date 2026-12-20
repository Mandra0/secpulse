"""SSRF-safe URL normalization and IP validation for SecPulse."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse


class UnsafeTargetError(ValueError):
    """Raised when a target URL is malformed or resolves to a restricted network."""


def normalize_url(raw: str) -> str:
    url = (raw or "").strip()
    if not url:
        raise UnsafeTargetError("URL cannot be empty.")
    if "://" not in url:
        url = f"https://{url}"

    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise UnsafeTargetError("Only http:// and https:// URLs are allowed.")
    if not parsed.hostname:
        raise UnsafeTargetError("URL must include a valid hostname.")
    if parsed.username or parsed.password:
        raise UnsafeTargetError("Embedded credentials in URL are not allowed.")
    return parsed.geturl()


def _is_restricted_ip(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str)
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_public_target(raw_url: str) -> tuple[str, str, list[str]]:
    """Normalize URL and ensure all resolved DNS IPs are public (SSRF protection)."""
    url = normalize_url(raw_url)
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()

    if host in ("localhost", "localhost.localdomain") or host.endswith(".local"):
        raise UnsafeTargetError(f"Blocked local hostname: {host}")

    # Direct IP literal check
    try:
        if _is_restricted_ip(host):
            raise UnsafeTargetError(f"Blocked private or restricted IP: {host}")
        return url, host, [host]
    except ValueError:
        pass

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise UnsafeTargetError(f"Could not resolve hostname '{host}': {exc}") from exc

    resolved_ips: list[str] = []
    for info in infos:
        ip_str = info[4][0]
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)
        if _is_restricted_ip(ip_str):
            raise UnsafeTargetError(
                f"Blocked SSRF target: '{host}' resolves to restricted IP {ip_str}."
            )

    if not resolved_ips:
        raise UnsafeTargetError(f"No IP addresses found for '{host}'.")

    return url, host, resolved_ips
