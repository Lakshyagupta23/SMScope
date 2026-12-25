"""Shared HTTP/WebSocket authorization; credentials are never included in diagnostics."""
import hmac
import ipaddress
import os
from fastapi import HTTPException


def allowed_origins():
    return [
        o.strip()
        for o in os.getenv(
            "ALLOWED_ORIGINS",
            "http://localhost:5173,http://127.0.0.1:5173,http://localhost:4174,http://127.0.0.1:4174,http://localhost:3000",
        ).split(",")
        if o.strip() and o.strip() != "*"
    ]


def configured_token():
    return os.getenv("SECUREMAILSCOPE_API_TOKEN", "").strip()


def origin_allowed(origin):
    # Missing Origin is allowed for non-browser CLI clients, subject to auth/loopback.
    return origin is None or origin in allowed_origins()


def loopback(host):
    if not host:
        return False
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host.lower() == "localhost"


def authorize(host, origin, token, dangerous=False):
    if not origin_allowed(origin):
        raise HTTPException(status_code=403, detail="Origin is not permitted")

    expected = configured_token()
    provided = (token or "").strip()

    if expected:
        if not provided or not hmac.compare_digest(provided, expected):
            raise HTTPException(status_code=401, detail="Invalid or missing API token")
        return

    # No backend token configured: fail closed for dangerous ops and non-loopback hosts.
    if dangerous:
        raise HTTPException(
            status_code=403,
            detail="Dangerous operations require SECUREMAILSCOPE_API_TOKEN to be configured on the backend",
        )
    if not loopback(host):
        raise HTTPException(
            status_code=401,
            detail="Remote access requires SECUREMAILSCOPE_API_TOKEN to be configured on the backend",
        )


def http_token(header):
    scheme, _, value = (header or "").partition(" ")
    return value.strip() if scheme.lower() == "bearer" else ""
