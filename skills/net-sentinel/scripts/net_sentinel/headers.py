from dataclasses import dataclass
from urllib.error import HTTPError
from urllib.request import Request, urlopen

SECURITY_HEADERS: tuple[tuple[str, int, str], ...] = (
    ("strict-transport-security", 20, "Enforces HTTPS via HSTS"),
    ("content-security-policy", 25, "Mitigates XSS and script injection"),
    ("x-content-type-options", 15, "Prevents MIME-type sniffing"),
    ("x-frame-options", 15, "Blocks clickjacking in iframes"),
    ("referrer-policy", 15, "Controls cross-origin referrer leakage"),
    ("permissions-policy", 10, "Restricts powerful browser APIs"),
)


@dataclass(frozen=True)
class HeaderAuditResult:
    """Result of auditing HTTP response security headers."""

    url: str
    status_code: int
    score: int
    present: dict[str, str]
    missing: list[str]


def evaluate_headers(url: str, status_code: int, headers: dict[str, str]) -> HeaderAuditResult:
    """Score a response header mapping against standard web security headers."""
    normalized = {k.lower(): v for k, v in headers.items()}
    present: dict[str, str] = {}
    missing: list[str] = []
    score = 0

    for name, weight, _ in SECURITY_HEADERS:
        if name in normalized and normalized[name].strip():
            present[name] = normalized[name].strip()
            score += weight
        else:
            missing.append(name)

    return HeaderAuditResult(
        url=url,
        status_code=status_code,
        score=score,
        present=present,
        missing=missing,
    )


def audit_url(url: str, timeout: float = 4.0) -> HeaderAuditResult:
    """Fetch HTTP headers from url and evaluate security posture."""
    req = Request(url, method="GET", headers={"User-Agent": "net-sentinel/0.1"})
    try:
        with urlopen(req, timeout=timeout) as resp:
            return evaluate_headers(url, resp.status, dict(resp.headers.items()))
    except HTTPError as err:
        return evaluate_headers(url, err.code, dict(err.headers.items()))
