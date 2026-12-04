"""Offline check of a connector update before anything is downloaded.

Each release is signed in CI with an Ed25519 key that never leaves GitHub
secrets / offline storage. The signed message binds the connector type, the
release version and the archive SHA-256, so neither the CDN (``latest.json``)
nor the API can point a connector at a build the release key did not sign, and
an older signed build cannot be replayed (updates must be strictly newer).

Same public key and message format in the Node.js and PHP connectors and in
``.github/scripts/publish-connectors-r2.sh``; keep them in sync.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from typing import Any, Dict, Optional, Tuple

RELEASE_PUBLIC_KEY_B64 = "ZWln6ImYcUqK6J4QoGHXWS5RsfnTTWNG2GTG5Ky+HR0="
_MESSAGE_PREFIX = "patcherly-connector-v1"
_SEMVER = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")


def release_message(connector_type: str, version: str, sha256: str) -> bytes:
    return f"{_MESSAGE_PREFIX}\n{connector_type}\n{version}\n{sha256}".encode("utf-8")


def _semver(value: str) -> Optional[Tuple[int, int, int]]:
    m = _SEMVER.match(str(value or "").strip().lstrip("v"))
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


# --- Ed25519 verification (RFC 8032 section 5.1.7), pure Python, no dependencies ---
_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493


def _inv(x: int) -> int:
    return pow(x, _P - 2, _P)


_D = -121665 * _inv(121666) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _add(p, q):
    a = (p[1] - p[0]) * (q[1] - q[0]) % _P
    b = (p[1] + p[0]) * (q[1] + q[0]) % _P
    c = 2 * p[3] * q[3] * _D % _P
    d = 2 * p[2] * q[2] % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _mul(s: int, p):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = _add(q, p)
        p = _add(p, p)
        s >>= 1
    return q


def _equal(p, q) -> bool:
    return (p[0] * q[2] - q[0] * p[2]) % _P == 0 and (p[1] * q[2] - q[1] * p[2]) % _P == 0


def _recover_x(y: int, sign: int) -> Optional[int]:
    if y >= _P:
        return None
    x2 = (y * y - 1) * _inv(_D * y * y + 1) % _P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


def _decompress(raw: bytes):
    y = int.from_bytes(raw, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % _P)


_GY = 4 * _inv(5) % _P
_GX = _recover_x(_GY, 0)
_G = (_GX, _GY, 1, _GX * _GY % _P)


def ed25519_verify(public: bytes, message: bytes, signature: bytes) -> bool:
    if len(public) != 32 or len(signature) != 64:
        return False
    a = _decompress(public)
    r = _decompress(signature[:32])
    if a is None or r is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    h = int.from_bytes(hashlib.sha512(signature[:32] + public + message).digest(), "little") % _L
    return _equal(_mul(s, _G), _add(r, _mul(h, a)))


def update_intent_refusal(
    intent: Dict[str, Any],
    *,
    connector_type: str,
    artifact: str,
    current_version: str,
    public_key_b64: str = RELEASE_PUBLIC_KEY_B64,
) -> Optional[str]:
    """Reason to refuse this update intent, or None when it may be downloaded."""
    desired = str(intent.get("desired_version") or "").strip()
    sha = str(intent.get("sha256") or "").strip().lower()
    if str(intent.get("artifact") or "").strip() != artifact:
        return "invalid_artifact"
    want, have = _semver(desired), _semver(current_version)
    if want is None or have is None:
        return "invalid_version"
    if want <= have:
        return "not_newer"
    sig_b64 = str(intent.get("signature") or "").strip()
    if not sig_b64:
        return "unsigned_release"
    try:
        sig = base64.b64decode(sig_b64, validate=True)
        key = base64.b64decode(public_key_b64, validate=True)
    except (binascii.Error, ValueError):
        return "bad_signature"
    if not ed25519_verify(key, release_message(connector_type, desired, sha), sig):
        return "bad_signature"
    return None
