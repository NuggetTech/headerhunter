from __future__ import annotations

from dataclasses import dataclass

import requests


@dataclass
class HeaderFinding:
    url: str
    status: int
    issues: list[str]
    cors: str | None


SEC_HEADERS = [
    "content-security-policy",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
]


def triage(url: str, timeout: float = 10.0) -> HeaderFinding:
    r = requests.get(url, timeout=timeout, allow_redirects=True, headers={"User-Agent": "headerhunter/0.1"})
    h = {k.lower(): v for k, v in r.headers.items()}

    issues: list[str] = []

    missing = [x for x in SEC_HEADERS if x not in h]
    if missing:
        issues.append("missing:" + ",".join(missing))

    # crude cookie flags check
    sc = h.get("set-cookie", "")
    if sc:
        if "secure" not in sc.lower():
            issues.append("cookie:missing_secure")
        if "httponly" not in sc.lower():
            issues.append("cookie:missing_httponly")
        if "samesite" not in sc.lower():
            issues.append("cookie:missing_samesite")

    cors = h.get("access-control-allow-origin")
    if cors:
        if cors.strip() == "*" and h.get("access-control-allow-credentials") == "true":
            issues.append("cors:wildcard_with_credentials")

    return HeaderFinding(url=r.url, status=r.status_code, issues=issues, cors=cors)
