from __future__ import annotations

import hashlib
import re
from urllib.parse import urlsplit, urlunsplit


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


def fingerprint(kind: str, message: str, stack: str | None, tenant_id: str = "default") -> str:
    leading_frames = "\n".join((stack or "").splitlines()[:5])
    normalized = "\n".join(
        re.sub(r"\s+", " ", part.strip()).lower()
        for part in (kind, message, leading_frames)
    )
    digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
    return f"tenant:{tenant_id}:{digest}"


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
