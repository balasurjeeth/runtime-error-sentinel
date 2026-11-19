from __future__ import annotations

import hashlib
import re
from urllib.parse import urlsplit, urlunsplit

_UUID = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
_ISO_TIMESTAMP = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}"
    r"(?:\.\d+)?(?:[Zz]|[+-]\d{2}:?\d{2})?\b"
)
_HEX_ADDRESS = re.compile(r"\b0x[0-9a-f]+\b", re.IGNORECASE)
_LONG_HEX_TOKEN = re.compile(r"\b[0-9a-f]{12,}\b", re.IGNORECASE)
_NUMBER = re.compile(r"\d+")
_RELEASE_VERSION = re.compile(
    r"(?:^|[^a-z0-9])v?(\d+(?:\.\d+)+)(?:[-+][a-z0-9.-]+)?$",
    re.IGNORECASE,
)
_URL = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_CONTENT_HASH = re.compile(r"[.-][0-9a-f]{8,}(?=\.[a-z0-9]+(?:$|[?#]))", re.IGNORECASE)
_SENSITIVE_VALUE = re.compile(
    r"""(?i)(["']?(?:password|token|authorization|cookie|secret)["']?\s*[:=]\s*)
    ([^\r\n,;}\]]+)""",
    re.VERBOSE,
)


def scrub_sensitive_text(value: str | None) -> str | None:
    if value is None:
        return None
    return _SENSITIVE_VALUE.sub(r"\1[REDACTED]", value)


def sanitize_url(url: str | None) -> str | None:
    if not url:
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        return None
    return urlunsplit((parts.scheme, parts.netloc.rsplit("@", 1)[-1], parts.path, "", ""))


def _normalize_url_match(match: re.Match[str]) -> str:
    value = match.group(0)
    punctuation = ""
    while value and value[-1] in ").,;]}":
        punctuation = value[-1] + punctuation
        value = value[:-1]

    position = ""
    position_match = re.search(r":\d+:\d+$", value)
    if position_match:
        position = position_match.group(0)
        value = value[: position_match.start()]

    try:
        parts = urlsplit(value)
    except ValueError:
        return match.group(0)
    if parts.scheme.lower() not in {"http", "https"} or not parts.netloc:
        return match.group(0)
    path = _CONTENT_HASH.sub(".[hash]", parts.path)
    normalized = urlunsplit((parts.scheme.lower(), parts.netloc.lower(), path, "", ""))
    return normalized + position + punctuation


def _normalize_fingerprint_part(value: str) -> str:
    value = _URL.sub(_normalize_url_match, value)
    value = _UUID.sub("<uuid>", value)
    value = _ISO_TIMESTAMP.sub("<timestamp>", value)
    value = _HEX_ADDRESS.sub("<address>", value)
    value = _LONG_HEX_TOKEN.sub("<address>", value)
    value = _NUMBER.sub("<number>", value)
    return re.sub(r"\s+", " ", value.strip()).lower()


def fingerprint(kind: str, message: str, stack: str | None, tenant_id: str = "default") -> str:
    leading_frames = "\n".join((stack or "").splitlines()[:3])
    normalized = "\n".join(
        _normalize_fingerprint_part(part)
        for part in (kind, message, leading_frames)
    )
    digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
    return f"tenant:{tenant_id}:{digest}"


def is_newer_release(previous: str | None, current: str | None) -> bool:
    if not previous or not current or previous == current:
        return False
    old_match = _RELEASE_VERSION.search(previous.strip())
    new_match = _RELEASE_VERSION.search(current.strip())
    if not old_match or not new_match:
        return False
    old_parts = tuple(int(part) for part in old_match.group(1).split("."))
    new_parts = tuple(int(part) for part in new_match.group(1).split("."))
    length = max(len(old_parts), len(new_parts))
    padded_old = old_parts + (0,) * (length - len(old_parts))
    padded_new = new_parts + (0,) * (length - len(new_parts))
    return padded_new > padded_old


def suggest_fix(kind: str, message: str, stack: str | None) -> str:
    description = f"{kind} {message} {stack or ''}".lower()
    if "cannot read properties of undefined" in description or "cannot read properties of null" in description:
        return "Check the value's initialization and guard optional or asynchronous data before reading its properties."
    if "referenceerror" in description or "is not defined" in description:
        return "Check the identifier's spelling, import, and scope; verify the code path that initializes it."
    if "networkerror" in description or "failed to fetch" in description:
        return "Check the request URL, network connectivity, CORS policy, and server response."
    if "syntaxerror" in description:
        return "Inspect the reported source location for malformed syntax and validate the generated bundle."
    if "keyerror" in description:
        return "Check that the mapping contains this key or use an explicit fallback for optional fields."
    return "Inspect the first application-owned stack frame and reproduce the failing input before changing code."
