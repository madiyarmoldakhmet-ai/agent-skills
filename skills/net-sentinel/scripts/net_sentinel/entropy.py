from dataclasses import dataclass
import hashlib
import math
import string


@dataclass(frozen=True)
class EntropyReport:
    """Password strength and entropy breakdown."""

    length: int
    pool_size: int
    entropy_bits: float
    rating: str
    sha256_prefix: str


def estimate_pool_size(secret: str) -> int:
    """Estimate character alphabet size based on present character classes."""
    pool = 0
    if any(c in string.ascii_lowercase for c in secret):
        pool += 26
    if any(c in string.ascii_uppercase for c in secret):
        pool += 26
    if any(c in string.digits for c in secret):
        pool += 10
    if any(c in string.punctuation or c.isspace() for c in secret):
        pool += 33
    if any(ord(c) > 127 for c in secret):
        pool += 64
    return pool


def analyze_entropy(secret: str) -> EntropyReport:
    """Compute combinatorial entropy bits and strength tier without storing raw secret."""
    if not secret:
        return EntropyReport(
            length=0,
            pool_size=0,
            entropy_bits=0.0,
            rating="Weak",
            sha256_prefix=hashlib.sha256(b"").hexdigest()[:12],
        )

    pool = max(estimate_pool_size(secret), 1)
    bits = round(len(secret) * math.log2(pool), 2)

    if bits < 40:
        rating = "Weak"
    elif bits < 60:
        rating = "Fair"
    elif bits < 80:
        rating = "Strong"
    else:
        rating = "Very Strong"

    digest = hashlib.sha256(secret.encode("utf-8")).hexdigest()[:12]
    return EntropyReport(
        length=len(secret),
        pool_size=pool,
        entropy_bits=bits,
        rating=rating,
        sha256_prefix=digest,
    )
