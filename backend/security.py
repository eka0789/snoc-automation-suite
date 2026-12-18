"""Cryptographic auth, RBAC, anti-IDOR site scope checks, HMAC, TOTP MFA, rate limiting, and log redaction."""

import base64
import hashlib
import hmac
import ipaddress
import re
import secrets
import socket
import struct
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Callable
from urllib.parse import quote, urlparse

import bcrypt
import jwt
from cryptography.fernet import Fernet
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.database import get_db
from backend.distributed import RedisBackedRateLimiter
from backend.models import User

SENSITIVE_KEYS = {
    "password",
    "password_hash",
    "token",
    "access_token",
    "refresh_token",
    "authorization",
    "cookie",
    "secret",
    "api_key",
    "apikey",
}


def validate_password_strength(password: str) -> None:
    """Enforce baseline enterprise password complexity (min 10 chars, upper/lower/digit/symbol)."""
    code_422 = getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422)
    if len(password) < 10:
        raise HTTPException(
            status_code=code_422,
            detail="Kata sandi baru minimal harus 10 karakter.",
        )
    if (
        not re.search(r"[A-Z]", password)
        or not re.search(r"[a-z]", password)
        or not re.search(r"[0-9]", password)
        or not re.search(r"[^A-Za-z0-9]", password)
    ):
        raise HTTPException(
            status_code=code_422,
            detail="Kata sandi harus mengandung huruf besar, huruf kecil, angka, dan karakter simbol.",
        )


def generate_csrf_token() -> str:
    """Return a high-entropy CSRF double-submit cookie token."""
    return secrets.token_urlsafe(32)


def generate_totp_secret() -> str:
    """Generate a Base32 RFC 6238 TOTP shared secret (20 bytes)."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def build_totp_uri(email: str, secret: str, issuer: str = "SNOC-Flow") -> str:
    """Build standard otpauth:// provisioning URI for Authenticator apps."""
    label = quote(f"{issuer}:{email}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"


def compute_totp(secret: str, for_time: int | None = None, step_seconds: int = 30, digits: int = 6) -> str:
    """Compute a 6-digit RFC 6238 TOTP token using stdlib hmac/hashlib."""
    padded = secret.strip().upper()
    padded += "=" * ((8 - len(padded) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    ts = int(time.time()) if for_time is None else int(for_time)
    counter = ts // step_seconds
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return str(code_int).zfill(digits)


def verify_totp_code(secret: str, code: str | None, window: int = 1) -> bool:
    """Verify a user-supplied TOTP code allowing +/- window 30s clock drift steps."""
    if not secret or not code:
        return False
    normalized = re.sub(r"\s+", "", code.strip())
    if not normalized.isdigit() or len(normalized) != 6:
        return False
    now = int(time.time())
    for step_offset in range(-window, window + 1):
        expected = compute_totp(secret, for_time=now + (step_offset * 30))
        if hmac.compare_digest(expected, normalized):
            return True
    return False


def get_client_ip(request: Request) -> str:
    """Resolve client IP safely, trusting X-Forwarded-For only from configured trusted proxies."""
    peer_ip = request.client.host if request.client and request.client.host else "unknown"
    settings = get_settings()
    if peer_ip in settings.trusted_proxy_set:
        xff = request.headers.get("X-Forwarded-For", "").strip()
        if xff:
            first_hop = xff.split(",")[0].strip()
            if first_hop:
                return first_hop
    return peer_ip


def hash_password(plain_password: str) -> str:
    """Hash password securely using bcrypt (cost 12)."""
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(plain_password.encode("utf-8"), salt).decode("utf-8")


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify plaintext password against stored bcrypt hash in constant time."""
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), password_hash.encode("utf-8"))
    except Exception:
        return False


def hash_token(token: str) -> str:
    """Compute SHA-256 hex digest for storing refresh tokens safely."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def generate_refresh_token() -> str:
    """Return a high-entropy cryptographic refresh token."""
    return secrets.token_urlsafe(48)


def create_access_token(user: User) -> str:
    """Issue a short-lived signed HS256 JWT carrying subject, role, and site scope."""
    settings = get_settings()
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user.id),
        "email": user.email,
        "role": user.role,
        "site_code": user.site_code,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=settings.snoc_access_token_minutes)).timestamp()),
        "type": "access",
    }
    return jwt.encode(payload, settings.snoc_jwt_secret, algorithm="HS256")


def decode_access_token(token: str) -> dict[str, Any]:
    """Validate JWT signature explicitly with HS256 and reject alg=none or expired tokens."""
    settings = get_settings()
    try:
        payload = jwt.decode(
            token,
            settings.snoc_jwt_secret,
            algorithms=["HS256"],
            options={"require": ["sub", "role", "site_code", "exp"]},
        )
        if payload.get("type") != "access":
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token type")
        return payload
    except jwt.PyJWTError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Sesi tidak valid atau kedaluwarsa")


def compute_hmac_signature(raw_body: bytes, secret: str) -> str:
    """Compute hex HMAC-SHA256 signature for webhook payload verification."""
    return hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()


def verify_webhook_hmac(
    raw_body: bytes,
    signature_header: str | None,
    timestamp_header: str | None = None,
    max_skew_seconds: int = 300,
    source_header: str | None = None,
) -> None:
    """Verify inbound webhook signature (per-source or global secret + anti-replay) in constant time."""
    if not signature_header:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing webhook signature")
    settings = get_settings()

    secret = settings.snoc_webhook_hmac_secret
    if source_header and source_header.strip():
        source_key = source_header.strip().lower()
        per_source = settings.webhook_secrets_map
        if source_key in per_source:
            secret = per_source[source_key]

    signed_payload = raw_body
    if timestamp_header is not None and timestamp_header.strip() != "":
        try:
            ts = int(timestamp_header.strip())
        except ValueError:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid webhook timestamp")
        if abs(int(time.time()) - ts) > max_skew_seconds:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Webhook timestamp expired (replay protection)",
            )
        signed_payload = f"{timestamp_header.strip()}.".encode("utf-8") + raw_body

    expected = compute_hmac_signature(signed_payload, secret)
    provided = signature_header.replace("sha256=", "").strip()
    if not hmac.compare_digest(expected, provided):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid webhook signature")


def _is_always_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Addresses that are NEVER permitted as outbound targets (cloud metadata, loopback, link-local)."""
    return (
        ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return ip_obj.is_private or _is_always_forbidden_ip(ip_obj)


def validate_outbound_host(
    raw_host: str,
    allowed_internal_hosts: set[str] | None = None,
) -> str:
    """Validate raw hostname or IP against SSRF blocks (loopback/metadata/private unless allowlisted)."""
    host = raw_host.strip().lower()
    if not host or host in {"localhost", "metadata.google.internal", "169.254.169.254"} or host.endswith(".internal"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Target host eksternal diblokir oleh kebijakan anti-SSRF",
        )

    allowset = {h.strip().lower() for h in (allowed_internal_hosts or set()) if h.strip()}
    is_explicit_internal = host in allowset

    try:
        ip_literal = ipaddress.ip_address(host)
        if _is_always_forbidden_ip(ip_literal):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Alamat loopback/metadata/link-local selalu diblokir (anti-SSRF)",
            )
        if ip_literal.is_private and not is_explicit_internal:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Alamat IP privat diblokir (anti-SSRF; tambahkan ke SNOC_ALLOWED_CONNECTOR_HOSTS jika appliance resmi)",
            )
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, None)
            for info in infos:
                resolved_ip = ipaddress.ip_address(info[4][0])
                if _is_always_forbidden_ip(resolved_ip):
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail="Resolusi DNS mengarah ke loopback/metadata (anti-SSRF)",
                    )
                if resolved_ip.is_private and not is_explicit_internal:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail="Resolusi DNS mengarah ke jaringan internal (anti-SSRF)",
                    )
        except OSError:
            pass

    return host


def validate_outbound_url(
    url: str,
    allow_http_dev: bool = False,
    allowed_internal_hosts: set[str] | None = None,
) -> str:
    """Validate outbound integration URL against SSRF, supporting explicit internal connector allowlist."""
    parsed = urlparse(url.strip())
    allowed_schemes = {"https", "http"} if allow_http_dev else {"https"}
    if parsed.scheme.lower() not in allowed_schemes or not parsed.hostname:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="URL eksternal tidak valid atau tidak aman")

    validate_outbound_host(parsed.hostname, allowed_internal_hosts=allowed_internal_hosts)
    return url.strip()


def redact_sensitive(data: Any) -> Any:
    """Recursively mask sensitive fields before writing structured logs or audit records."""
    if isinstance(data, dict):
        sanitized: dict[str, Any] = {}
        for key, value in data.items():
            lowered = str(key).lower()
            if any(marker in lowered for marker in SENSITIVE_KEYS):
                sanitized[key] = "[REDACTED]"
            else:
                sanitized[key] = redact_sensitive(value)
        return sanitized
    if isinstance(data, list):
        return [redact_sensitive(item) for item in data]
    return data


SlidingWindowRateLimiter = RedisBackedRateLimiter
login_rate_limiter = RedisBackedRateLimiter()


def extract_bearer_or_cookie_token(request: Request) -> str | None:
    """Read access token from HttpOnly cookie first, or Authorization Bearer header."""
    cookie_token = request.cookies.get("snoc_access_token")
    if cookie_token:
        return cookie_token
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header[len("Bearer ") :].strip()
    return None


def get_current_user(request: Request, db: Session = Depends(get_db)) -> User:
    """Authenticate current request via server-verified JWT and active user lookup."""
    token = extract_bearer_or_cookie_token(request)
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Autentikasi diperlukan")
    payload = decode_access_token(token)
    try:
        user_id = int(payload["sub"])
    except (ValueError, TypeError):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token tidak valid")

    user = db.get(User, user_id)
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Pengguna tidak aktif atau tidak ditemukan")
    return user


def require_roles(*allowed_roles: str) -> Callable[[User], User]:
    """Dependency factory enforcing RBAC on protected endpoints."""

    def _checker(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Peran Anda tidak memiliki izin untuk melakukan tindakan ini",
            )
        return current_user

    return _checker


def enforce_site_access(user: User, resource_site_code: str) -> None:
    """Anti-IDOR site boundary enforcement (ALL role scope sees all sites; site role only owns its site)."""
    if user.site_code == "ALL":
        return
    if user.site_code != resource_site_code:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Akses lintas site ditolak (kebijakan isolasi site)",
        )


def _derive_fernet_key() -> bytes:
    """Derive a deterministic 32-byte URL-safe Fernet key from config secret material."""
    settings = get_settings()
    raw = (settings.snoc_connector_enc_key or settings.snoc_jwt_secret).encode("utf-8")
    digest = hashlib.sha256(raw).digest()
    return base64.urlsafe_b64encode(digest)


def encrypt_connector_secret(plaintext: str) -> str:
    """Encrypt connector credentials at rest using Fernet symmetric authenticated encryption."""
    cleaned = plaintext.strip()
    if not cleaned:
        return ""
    return Fernet(_derive_fernet_key()).encrypt(cleaned.encode("utf-8")).decode("ascii")


def decrypt_connector_secret(ciphertext: str | None) -> str:
    """Decrypt connector credentials stored in ConnectorEndpoint."""
    if not ciphertext:
        return ""
    return Fernet(_derive_fernet_key()).decrypt(ciphertext.encode("ascii")).decode("utf-8")


def resolve_json_path(data: Any, expr: Any) -> Any:
    """Safely evaluate simple dotted/indexed JSONPath expressions (e.g. '$.device.hostname', 'alerts.0.msg')."""
    if not isinstance(expr, str) or not expr.strip():
        return None
    path = expr.strip()
    if path.startswith("$."):
        path = path[2:]
    elif path.startswith("$"):
        path = path[1:]
    parts = [p for p in re.split(r"[.\[\]]+", path) if p][:10]
    current: Any = data
    for part in parts:
        if isinstance(current, dict):
            if part not in current:
                return None
            current = current[part]
        elif isinstance(current, list):
            if not part.isdigit():
                return None
            idx = int(part)
            if idx < 0 or idx >= len(current):
                return None
            current = current[idx]
        else:
            return None
    return current
