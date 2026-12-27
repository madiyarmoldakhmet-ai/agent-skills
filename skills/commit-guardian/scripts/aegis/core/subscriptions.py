"""
Subscription, Quota & Cryptographic License Engine for Commit Guardian.

Supports both Cloud SaaS (per-client `X-CG-License` header / WebSocket license key)
and Air-Gapped On-Premise Docker (`CG_LICENSE_KEY` env var or server-persisted SQLite
license) with zero external payment/auth dependencies.

License Key Format:
    CG-<TIER>-<base64url(json_payload)>.<base64url(signature)>

Signing:
    - Primary: Ed25519 asymmetric signature (`CG_LICENSE_PRIVATE_KEY` for issuing,
      `CG_LICENSE_PUBLIC_KEY` for offline verification — open-source users cannot forge
      valid keys even with full source code access).
    - Auto-bootstrap: If no key env vars are set and `CG_LICENSE_SECRET` is unset,
      generates a persistent local Ed25519 keypair in `<db_dir>/.license_ed25519.pem`
      with mode `0600`.
    - Optional HMAC fallback: If `CG_LICENSE_SECRET` is explicitly set (and Ed25519
      keys are not), signs/verifies with HMAC-SHA256 (`alg: "hs256"`).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import sqlite3
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Dict, Iterator, List, Literal, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from aegis.core.config import settings

logger = logging.getLogger("aegis.subscriptions")


class PlanTier(str, Enum):
    FREE = "free"
    PRO = "pro"
    TEAM = "team"
    ENTERPRISE = "enterprise"


_TIER_TO_PREFIX: Dict[PlanTier, str] = {
    PlanTier.PRO: "PRO",
    PlanTier.TEAM: "TEAM",
    PlanTier.ENTERPRISE: "ENT",
}
_PREFIX_TO_TIER: Dict[str, PlanTier] = {v: k for k, v in _TIER_TO_PREFIX.items()}

_LICENSE_KEY_RE = re.compile(r"^CG-(PRO|TEAM|ENT)-([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)$")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS subscription_usage (
    day_utc      TEXT    NOT NULL,
    subject_hash TEXT    NOT NULL,
    metric       TEXT    NOT NULL,
    count        INTEGER NOT NULL DEFAULT 0,
    updated_at   TEXT    NOT NULL,
    PRIMARY KEY (day_utc, subject_hash, metric)
);
CREATE INDEX IF NOT EXISTS idx_sub_usage_day ON subscription_usage (day_utc);

CREATE TABLE IF NOT EXISTS revoked_licenses (
    jti        TEXT PRIMARY KEY,
    revoked_at TEXT NOT NULL,
    reason     TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS active_license (
    id           INTEGER PRIMARY KEY CHECK (id = 1),
    license_key  TEXT NOT NULL,
    activated_at TEXT NOT NULL
);
"""


@dataclass(frozen=True)
class PlanSpec:
    tier: PlanTier
    name: str
    badge: str
    price_kzt: int
    price_usd: int
    price_display: str
    daily_scans: int  # -1 means unlimited
    daily_chat: int  # -1 means unlimited
    seats: int
    auto_fix_pr: bool
    pdf_export: bool
    air_gap_license: bool
    compliance_packs: Tuple[str, ...]
    tagline: str
    highlights: Tuple[str, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tier": self.tier.value,
            "name": self.name,
            "badge": self.badge,
            "price_kzt": self.price_kzt,
            "price_usd": self.price_usd,
            "price_display": self.price_display,
            "daily_scans": self.daily_scans,
            "daily_chat": self.daily_chat,
            "seats": self.seats,
            "auto_fix_pr": self.auto_fix_pr,
            "pdf_export": self.pdf_export,
            "air_gap_license": self.air_gap_license,
            "compliance_packs": list(self.compliance_packs),
            "tagline": self.tagline,
            "highlights": list(self.highlights),
        }


PLAN_SPECS: Dict[PlanTier, PlanSpec] = {
    PlanTier.FREE: PlanSpec(
        tier=PlanTier.FREE,
        name="Full",
        badge="FULL",
        price_kzt=0,
        price_usd=0,
        price_display="Included",
        daily_scans=-1,
        daily_chat=-1,
        seats=1,
        auto_fix_pr=True,
        pdf_export=True,
        air_gap_license=True,
        compliance_packs=("gdpr", "pci-dss", "soc2", "kz-coap"),
        tagline="All local AppSec engines, compliance packs, Self-Heal, and PDF/SARIF export unlocked",
        highlights=(
            "Unlimited local repository & ZIP scans",
            "All 4 compliance packs: GDPR, PCI-DSS, SOC 2, KZ CoAP",
            "Proof-Carrying Self-Heal with sandbox verification",
            "Markdown, SARIF, and Compliance PDF report export",
            "Air-gapped by default (0 bytes cloud egress)",
        ),
    ),
    PlanTier.PRO: PlanSpec(
        tier=PlanTier.PRO,
        name="Pro",
        badge="PRO",
        price_kzt=19_900,
        price_usd=39,
        price_display="19 900 ₸/мес",
        daily_scans=50,
        daily_chat=200,
        seats=1,
        auto_fix_pr=True,
        pdf_export=True,
        air_gap_license=False,
        compliance_packs=("gdpr", "pci-dss", "soc2", "kz-coap"),
        tagline="Для инди-разработчиков и стартапов",
        highlights=(
            "50 сканов репо / ZIP в сутки",
            "200 сообщений AI Copilot в сутки",
            "Auto-Fix → атомарный GitHub PR / Commit",
            "Официальные Compliance PDF-отчёты",
            "Все 4 комплаенс-пака: GDPR, PCI-DSS, SOC2, КоАП РК",
        ),
    ),
    PlanTier.TEAM: PlanSpec(
        tier=PlanTier.TEAM,
        name="Team",
        badge="TEAM",
        price_kzt=190_000,
        price_usd=380,
        price_display="190 000 ₸/мес",
        daily_scans=-1,
        daily_chat=-1,
        seats=25,
        auto_fix_pr=True,
        pdf_export=True,
        air_gap_license=True,
        compliance_packs=("gdpr", "pci-dss", "soc2", "kz-coap"),
        tagline="Для финтех- и продуктовых команд до 25 разработчиков",
        highlights=(
            "Безлимитные сканы и AI Copilot",
            "Auto-Fix GitHub PR + Compliance PDF без ограничений",
            "Air-Gap Docker-лицензия (0 байт кода в облако)",
            "До 25 разработчиков в команде",
            "Приоритетные параллельные сканы и поддержка",
        ),
    ),
    PlanTier.ENTERPRISE: PlanSpec(
        tier=PlanTier.ENTERPRISE,
        name="Enterprise",
        badge="ENT",
        price_kzt=650_000,
        price_usd=1300,
        price_display="от 650 000 ₸/мес",
        daily_scans=-1,
        daily_chat=-1,
        seats=100,
        auto_fix_pr=True,
        pdf_export=True,
        air_gap_license=True,
        compliance_packs=("gdpr", "pci-dss", "soc2", "kz-coap"),
        tagline="Для банков, телекома и госсектора (On-Premise)",
        highlights=(
            "Всё из Team + 100+ мест и выделенный SLA",
            "Офлайн Ed25519-лицензия для закрытого контура",
            "Кастомные правила комплаенса и RBAC/SSO",
            "Договор, ЭСФ и безналичная оплата для юрлиц РК",
        ),
    ),
}


@dataclass(frozen=True)
class VerifiedLicense:
    valid: bool
    tier: PlanTier = PlanTier.FREE
    holder: str = ""
    jti: str = ""
    seats: int = 1
    issued_at: Optional[int] = None
    expires_at: Optional[int] = None
    algorithm: str = "ed25519"
    error: Optional[str] = None
    raw_key: str = ""

    @property
    def expires_iso(self) -> Optional[str]:
        if not self.expires_at:
            return None
        return datetime.fromtimestamp(self.expires_at, tz=timezone.utc).strftime("%Y-%m-%d")

    def to_public_dict(self) -> Dict[str, Any]:
        return {
            "valid": self.valid,
            "tier": self.tier.value,
            "holder": self.holder,
            "jti": self.jti,
            "seats": self.seats,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "expires_date": self.expires_iso,
            "algorithm": self.algorithm,
            "error": self.error,
        }


@dataclass(frozen=True)
class AccessContext:
    tier: PlanTier
    spec: PlanSpec
    subject_hash: str
    source: Literal["free", "header", "env", "server_db", "bridge"]
    license: Optional[VerifiedLicense] = None
    license_error: Optional[str] = None


BRIDGE_SERVICE_TOKEN = "__CG_TRUSTED_ATTACKDNA_BRIDGE__"


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(token: str) -> bytes:
    pad = "=" * (-len(token) % 4)
    raw = base64.urlsafe_b64decode((token + pad).encode("ascii"))
    # Reject non-canonical trailing base64url padding bits (prevents signature malleability)
    if _b64url_encode(raw) != token:
        raise ValueError("Non-canonical base64url encoding")
    return raw


def _utc_day() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _utc_now_ts() -> int:
    return int(datetime.now(timezone.utc).timestamp())


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def is_subscription_enforced() -> bool:
    """
    Determine whether quota/paywall enforcement is active.
    - Respects `CG_ENFORCE_SUBSCRIPTIONS` env var ("true"/"false") first.
    - Respects `settings.cg_enforce_subscriptions` if explicitly set.
    - Defaults to `False` only inside pytest unless explicitly overridden, so existing
      regression suites don't trip Free-tier daily quotas, and `True` in all real runtimes.
    """
    raw = os.environ.get("CG_ENFORCE_SUBSCRIPTIONS")
    if raw is not None and raw.strip() != "":
        return raw.strip().lower() in {"1", "true", "yes", "on"}
    if settings.cg_enforce_subscriptions is not None:
        return bool(settings.cg_enforce_subscriptions)
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return False
    return True


def list_pricing_tiers() -> List[Dict[str, Any]]:
    return [PLAN_SPECS[t].to_dict() for t in (PlanTier.FREE, PlanTier.PRO, PlanTier.TEAM, PlanTier.ENTERPRISE)]


def generate_ed25519_keypair() -> Tuple[str, str]:
    """Generate a compact single-line Ed25519 keypair (base64url raw 32-byte private, public)."""
    priv = Ed25519PrivateKey.generate()
    priv_raw = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return _b64url_encode(priv_raw), _b64url_encode(pub_raw)


def _load_ed25519_private_key(raw_value: str) -> Ed25519PrivateKey:
    val = raw_value.strip()
    if not val:
        raise ValueError("Empty Ed25519 private key.")
    # Support file path when a path to an existing PEM file is passed
    if not val.startswith("-----") and len(val) < 260 and Path(val).is_file():
        val = Path(val).read_text(encoding="utf-8").strip()
    normalized = val.replace("\\n", "\n")
    if "BEGIN PRIVATE KEY" in normalized:
        key = serialization.load_pem_private_key(normalized.encode("utf-8"), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("Configured PEM private key is not Ed25519.")
        return key
    raw_bytes = _b64url_decode(val)
    if len(raw_bytes) != 32:
        raise ValueError(f"Expected 32-byte Ed25519 private key seed, got {len(raw_bytes)} bytes.")
    return Ed25519PrivateKey.from_private_bytes(raw_bytes)


def _load_ed25519_public_key(raw_value: str) -> Ed25519PublicKey:
    val = raw_value.strip()
    if not val:
        raise ValueError("Empty Ed25519 public key.")
    if not val.startswith("-----") and len(val) < 260 and Path(val).is_file():
        val = Path(val).read_text(encoding="utf-8").strip()
    normalized = val.replace("\\n", "\n")
    if "BEGIN PUBLIC KEY" in normalized:
        key = serialization.load_pem_public_key(normalized.encode("utf-8"))
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError("Configured PEM public key is not Ed25519.")
        return key
    raw_bytes = _b64url_decode(val)
    if len(raw_bytes) != 32:
        raise ValueError(f"Expected 32-byte Ed25519 public key, got {len(raw_bytes)} bytes.")
    return Ed25519PublicKey.from_public_bytes(raw_bytes)


def _default_keypair_path(db_path: Optional[Path] = None) -> Path:
    base = Path(db_path).parent if db_path else Path(settings.metrics_db_path).parent
    return base / ".license_ed25519.pem"


def _load_or_create_local_ed25519(db_path: Optional[Path] = None) -> Ed25519PrivateKey:
    key_file = _default_keypair_path(db_path)
    if key_file.is_file():
        return _load_ed25519_private_key(key_file.read_text(encoding="utf-8"))
    key_file.parent.mkdir(parents=True, exist_ok=True)
    priv = Ed25519PrivateKey.generate()
    pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    key_file.write_bytes(pem)
    try:
        os.chmod(key_file, 0o600)
    except OSError:
        pass
    logger.info(f"Generated local Ed25519 license keypair at {key_file}")
    return priv


def resolve_signing_material(
    db_path: Optional[Path] = None,
) -> Tuple[Optional[Ed25519PrivateKey], Optional[Ed25519PublicKey], Optional[str]]:
    """
    Resolve active cryptographic material:
    Returns `(ed25519_private_key, ed25519_public_key, hmac_secret)`.
    Priority:
      1. Explicit `CG_LICENSE_PRIVATE_KEY` / `CG_LICENSE_PUBLIC_KEY` env vars (or settings).
      2. Explicit `CG_LICENSE_SECRET` HMAC fallback (when no Ed25519 keys are configured).
      3. Persistent local Ed25519 keypair stored in `<db_dir>/.license_ed25519.pem` (0600).
    """
    priv_raw = (os.environ.get("CG_LICENSE_PRIVATE_KEY") or settings.cg_license_private_key or "").strip()
    pub_raw = (os.environ.get("CG_LICENSE_PUBLIC_KEY") or settings.cg_license_public_key or "").strip()
    hmac_secret = (os.environ.get("CG_LICENSE_SECRET") or settings.cg_license_secret or "").strip() or None

    priv_key: Optional[Ed25519PrivateKey] = _load_ed25519_private_key(priv_raw) if priv_raw else None
    pub_key: Optional[Ed25519PublicKey] = _load_ed25519_public_key(pub_raw) if pub_raw else None

    if priv_key and not pub_key:
        pub_key = priv_key.public_key()

    if priv_key or pub_key:
        return priv_key, pub_key, hmac_secret

    if hmac_secret:
        return None, None, hmac_secret

    local_priv = _load_or_create_local_ed25519(db_path)
    return local_priv, local_priv.public_key(), None


def issue_license_key(
    tier: PlanTier | str,
    holder: str,
    days: int = 30,
    seats: Optional[int] = None,
    jti: Optional[str] = None,
    db_path: Optional[Path] = None,
) -> Tuple[str, Dict[str, Any]]:
    """
    Mint a cryptographically signed Commit Guardian license key.
    Returns `(license_key_str, decoded_claims_dict)`.
    """
    norm_tier = PlanTier(tier.strip().lower()) if isinstance(tier, str) else tier
    if norm_tier == PlanTier.FREE:
        raise ValueError("Cannot issue a paid license key for the Free tier. Choose pro, team, or enterprise.")

    clean_holder = (holder or "").strip()
    if not clean_holder:
        raise ValueError("License holder / organization name is required.")
    if days < 1 or days > 3650:
        raise ValueError("License validity `days` must be between 1 and 3650.")

    spec = PLAN_SPECS[norm_tier]
    effective_seats = seats if (seats is not None and seats > 0) else spec.seats
    now = _utc_now_ts()
    exp = now + int(days) * 86400
    token_id = (jti or secrets.token_hex(8)).strip()
    prefix = _TIER_TO_PREFIX[norm_tier]

    priv_key, _, hmac_secret = resolve_signing_material(db_path=db_path)
    if priv_key is not None:
        alg = "ed25519"
    elif hmac_secret:
        alg = "hs256"
    else:
        raise RuntimeError(
            "Private signing key (`CG_LICENSE_PRIVATE_KEY`) is required to issue licenses on a verifier-only node."
        )

    claims: Dict[str, Any] = {
        "alg": alg,
        "exp": exp,
        "holder": clean_holder[:96],
        "iat": now,
        "jti": token_id,
        "seats": int(effective_seats),
        "tier": norm_tier.value,
        "v": 1,
    }
    payload_bytes = json.dumps(claims, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")
    payload_b64 = _b64url_encode(payload_bytes)
    signing_input = f"CG-{prefix}-{payload_b64}".encode("ascii")

    if priv_key is not None:
        sig_bytes = priv_key.sign(signing_input)
    else:
        assert hmac_secret is not None
        sig_bytes = hmac.new(hmac_secret.encode("utf-8"), signing_input, hashlib.sha256).digest()

    sig_b64 = _b64url_encode(sig_bytes)
    full_key = f"CG-{prefix}-{payload_b64}.{sig_b64}"
    return full_key, claims


def verify_license_key(
    raw_key: Optional[str],
    store: Optional["SubscriptionStore"] = None,
    db_path: Optional[Path] = None,
) -> VerifiedLicense:
    """
    Cryptographically verify a `CG-<TIER>-<payload>.<sig>` license key offline.
    Checks format, tier/prefix binding, Ed25519 or HMAC signature, expiration, and revocation list.
    """
    clean = (raw_key or "").strip()
    if not clean:
        return VerifiedLicense(valid=False, error="Лицензионный ключ не указан.")

    match = _LICENSE_KEY_RE.match(clean)
    if not match:
        return VerifiedLicense(
            valid=False,
            error="Неверный формат ключа. Ожидается формат `CG-PRO-...`, `CG-TEAM-...` или `CG-ENT-...`.",
            raw_key=clean,
        )

    prefix, payload_b64, sig_b64 = match.groups()
    expected_tier = _PREFIX_TO_TIER[prefix]

    try:
        payload_bytes = _b64url_decode(payload_b64)
        sig_bytes = _b64url_decode(sig_b64)
        claims = json.loads(payload_bytes.decode("utf-8"))
        if not isinstance(claims, dict):
            raise ValueError("Payload is not a JSON object")
    except Exception:
        return VerifiedLicense(valid=False, error="Повреждённый лицензионный ключ (ошибка декодирования).", raw_key=clean)

    claim_tier_str = str(claims.get("tier") or "").strip().lower()
    if claim_tier_str != expected_tier.value:
        return VerifiedLicense(valid=False, error="Несоответствие тарифа и префикса лицензии.", raw_key=clean)

    alg = str(claims.get("alg") or "ed25519").strip().lower()
    signing_input = f"CG-{prefix}-{payload_b64}".encode("ascii")

    effective_db = store.db_path if store is not None else db_path
    try:
        _, pub_key, hmac_secret = resolve_signing_material(db_path=effective_db)
    except Exception as key_err:
        return VerifiedLicense(valid=False, error=f"Ошибка конфигурации ключа проверки: {key_err}", raw_key=clean)

    sig_ok = False
    if alg == "ed25519":
        if pub_key is None:
            return VerifiedLicense(
                valid=False,
                error="На сервере не настроен публичный ключ Ed25519 (`CG_LICENSE_PUBLIC_KEY`).",
                raw_key=clean,
            )
        try:
            pub_key.verify(sig_bytes, signing_input)
            sig_ok = True
        except InvalidSignature:
            sig_ok = False
    elif alg == "hs256":
        if not hmac_secret:
            return VerifiedLicense(
                valid=False,
                error="Для проверки HS256-ключа требуется переменная `CG_LICENSE_SECRET`.",
                raw_key=clean,
            )
        expected_sig = hmac.new(hmac_secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
        sig_ok = hmac.compare_digest(sig_bytes, expected_sig)
    else:
        return VerifiedLicense(valid=False, error=f"Неподдерживаемый алгоритм подписи: {alg}.", raw_key=clean)

    if not sig_ok:
        return VerifiedLicense(valid=False, error="Недействительная криптографическая подпись лицензии.", raw_key=clean)

    try:
        exp_ts = int(claims["exp"])
        iat_ts = int(claims.get("iat") or 0)
        seats = int(claims.get("seats") or PLAN_SPECS[expected_tier].seats)
    except (KeyError, TypeError, ValueError):
        return VerifiedLicense(valid=False, error="В лицензии отсутствуют обязательные поля срока действия.", raw_key=clean)

    jti = str(claims.get("jti") or "").strip()
    holder = str(claims.get("holder") or "Licensed User").strip()

    now = _utc_now_ts()
    if exp_ts <= now:
        exp_str = datetime.fromtimestamp(exp_ts, tz=timezone.utc).strftime("%Y-%m-%d")
        return VerifiedLicense(
            valid=False,
            tier=expected_tier,
            holder=holder,
            jti=jti,
            seats=seats,
            issued_at=iat_ts,
            expires_at=exp_ts,
            algorithm=alg,
            error=f"Срок действия лицензии истёк ({exp_str}). Продлите подписку для продолжения.",
            raw_key=clean,
        )

    active_store = store or get_subscription_store()
    if jti and active_store.is_revoked(jti):
        return VerifiedLicense(
            valid=False,
            tier=expected_tier,
            holder=holder,
            jti=jti,
            seats=seats,
            issued_at=iat_ts,
            expires_at=exp_ts,
            algorithm=alg,
            error="Эта лицензия отозвана администратором.",
            raw_key=clean,
        )

    return VerifiedLicense(
        valid=True,
        tier=expected_tier,
        holder=holder,
        jti=jti,
        seats=max(1, seats),
        issued_at=iat_ts,
        expires_at=exp_ts,
        algorithm=alg,
        raw_key=clean,
    )


def extract_client_ip(conn_obj: Any) -> str:
    """Extract real client IP from FastAPI Request or WebSocket behind Render/reverse proxies."""
    headers = getattr(conn_obj, "headers", None)
    if headers is not None:
        xff = headers.get("x-forwarded-for") or headers.get("X-Forwarded-For")
        if xff:
            first = xff.split(",")[0].strip()
            if first:
                return first
        x_real = headers.get("x-real-ip") or headers.get("X-Real-IP")
        if x_real and x_real.strip():
            return x_real.strip()
    client = getattr(conn_obj, "client", None)
    host = getattr(client, "host", None) if client is not None else None
    return str(host or "127.0.0.1").strip()


def verify_bridge_secret(conn_obj: Any) -> bool:
    """
    Constant-time verification for trusted partner service-to-service calls from
    AttackDNA (`Threshold_ai`) carrying `X-AttackDNA-Key` or `X-API-Key` matching
    our configured `ATTACKDNA_API_KEY` (fail-closed when unset).
    """
    expected = (os.environ.get("ATTACKDNA_API_KEY") or settings.attackdna_api_key or "").strip()
    if not expected:
        return False
    headers = getattr(conn_obj, "headers", None)
    if headers is None:
        return False
    for hdr_name in ("x-attackdna-key", "X-AttackDNA-Key", "x-api-key", "X-API-Key"):
        val = (headers.get(hdr_name) or "").strip()
        if val and hmac.compare_digest(val, expected):
            return True
    auth = (headers.get("authorization") or headers.get("Authorization") or "").strip()
    if auth.lower().startswith("bearer "):
        tok = auth[7:].strip()
        if tok and hmac.compare_digest(tok, expected):
            return True
    return False


def extract_license_from_request(conn_obj: Any) -> Optional[str]:
    """Read license key from `X-CG-License` header, `?license=` query param, or trusted AttackDNA bridge key."""
    headers = getattr(conn_obj, "headers", None)
    if headers is not None:
        hdr = (headers.get("x-cg-license") or headers.get("X-CG-License") or "").strip()
        if hdr:
            return hdr
    query_params = getattr(conn_obj, "query_params", None)
    if query_params is not None:
        qp = (query_params.get("license") or "").strip()
        if qp:
            return qp
    if verify_bridge_secret(conn_obj):
        return BRIDGE_SERVICE_TOKEN
    return None


def verify_admin_secret(provided: Optional[str]) -> bool:
    """Constant-time check against `CG_ADMIN_SECRET` for admin issue/revoke endpoints."""
    expected = (os.environ.get("CG_ADMIN_SECRET") or settings.cg_admin_secret or "").strip()
    if not expected:
        return False
    return hmac.compare_digest((provided or "").strip(), expected)


class SubscriptionStore:
    """Thread-safe SQLite store for daily quotas, revoked license IDs, and active server license."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._salt = (
            os.environ.get("CG_ADMIN_SECRET")
            or os.environ.get("CG_LICENSE_SECRET")
            or "commit-guardian-quota-salt-v1"
        )
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.executescript(_SCHEMA)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=15)
        conn.row_factory = sqlite3.Row
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _hash_subject(self, raw_subject: str) -> str:
        digest = hashlib.sha256(f"{self._salt}:{raw_subject}".encode("utf-8")).hexdigest()
        return digest[:24]

    # --- Revocation & Server-Wide License Persistence ---

    def is_revoked(self, jti: str) -> bool:
        if not jti:
            return False
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT 1 FROM revoked_licenses WHERE jti = ?", (jti,)).fetchone()
            return row is not None

    def revoke_license(self, jti_or_key: str, reason: str = "") -> str:
        """Revoke a license by JTI or full `CG-...` key string. Returns revoked JTI."""
        target = (jti_or_key or "").strip()
        if not target:
            raise ValueError("Provide a license key or JTI to revoke.")

        jti = target
        match = _LICENSE_KEY_RE.match(target)
        if match:
            try:
                claims = json.loads(_b64url_decode(match.group(2)).decode("utf-8"))
                jti = str(claims.get("jti") or "").strip()
            except Exception as exc:
                raise ValueError(f"Could not decode JTI from license key: {exc}") from exc
        if not jti:
            raise ValueError("License key does not contain a JTI.")

        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO revoked_licenses (jti, revoked_at, reason)
                VALUES (?, ?, ?)
                ON CONFLICT(jti) DO UPDATE SET revoked_at = excluded.revoked_at, reason = excluded.reason
                """,
                (jti, _utc_now_iso(), (reason or "").strip()[:240]),
            )
        return jti

    def get_server_license(self) -> Optional[str]:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT license_key FROM active_license WHERE id = 1").fetchone()
            return str(row["license_key"]).strip() if row else None

    def set_server_license(self, license_key: str) -> VerifiedLicense:
        verified = verify_license_key(license_key, store=self)
        if not verified.valid:
            return verified
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO active_license (id, license_key, activated_at)
                VALUES (1, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    license_key = excluded.license_key,
                    activated_at = excluded.activated_at
                """,
                (verified.raw_key, _utc_now_iso()),
            )
        return verified

    def clear_server_license(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM active_license WHERE id = 1")

    # --- Access Resolution & Usage Quotas ---

    def resolve_access(
        self,
        request_license: Optional[str] = None,
        client_ip: str = "127.0.0.1",
    ) -> AccessContext:
        """
        Resolve effective plan tier for a request.
        Priority: trusted AttackDNA bridge -> request header/param key -> `CG_LICENSE_KEY` env -> SQLite `active_license` -> Free.
        """
        if request_license == BRIDGE_SERVICE_TOKEN:
            bridge_lic = VerifiedLicense(
                valid=True,
                tier=PlanTier.TEAM,
                holder="AttackDNA Bridge",
                jti="attackdna-bridge",
                seats=PLAN_SPECS[PlanTier.TEAM].seats,
                algorithm="bridge_key",
            )
            return AccessContext(
                tier=PlanTier.TEAM,
                spec=PLAN_SPECS[PlanTier.TEAM],
                subject_hash=self._hash_subject("bridge:attackdna"),
                source="bridge",
                license=bridge_lic,
            )

        license_error: Optional[str] = None

        candidates: List[Tuple[Literal["header", "env", "server_db"], Optional[str]]] = [
            ("header", (request_license or "").strip() or None),
            ("env", (os.environ.get("CG_LICENSE_KEY") or settings.cg_license_key or "").strip() or None),
            ("server_db", self.get_server_license()),
        ]

        for source, raw_key in candidates:
            if not raw_key:
                continue
            verified = verify_license_key(raw_key, store=self)
            if verified.valid:
                subject = self._hash_subject(f"lic:{verified.jti or verified.holder}")
                return AccessContext(
                    tier=verified.tier,
                    spec=PLAN_SPECS[verified.tier],
                    subject_hash=subject,
                    source=source,
                    license=verified,
                )
            if source == "header" and not license_error:
                license_error = verified.error

        return AccessContext(
            tier=PlanTier.FREE,
            spec=PLAN_SPECS[PlanTier.FREE],
            subject_hash=self._hash_subject(f"ip:{client_ip or '127.0.0.1'}"),
            source="free",
            license=None,
            license_error=license_error,
        )

    def get_usage_snapshot(self, access: AccessContext) -> Dict[str, Any]:
        day = _utc_day()
        counts: Dict[str, int] = {"scan": 0, "chat": 0}
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT metric, count FROM subscription_usage WHERE day_utc = ? AND subject_hash = ?",
                (day, access.subject_hash),
            ).fetchall()
            for r in rows:
                counts[str(r["metric"])] = int(r["count"])

        scans_limit = access.spec.daily_scans
        chat_limit = access.spec.daily_chat
        return {
            "day_utc": day,
            "scans_used": counts["scan"],
            "scans_limit": scans_limit,
            "scans_remaining": -1 if scans_limit < 0 else max(0, scans_limit - counts["scan"]),
            "chat_used": counts["chat"],
            "chat_limit": chat_limit,
            "chat_remaining": -1 if chat_limit < 0 else max(0, chat_limit - counts["chat"]),
        }

    def build_upgrade_payload(
        self,
        access: AccessContext,
        feature: str,
        required_tier: PlanTier,
        message: str,
    ) -> Dict[str, Any]:
        return {
            "error": message,
            "code": "UPGRADE_REQUIRED",
            "feature": feature,
            "current_tier": access.tier.value,
            "required_tier": required_tier.value,
            "usage": self.get_usage_snapshot(access),
            "payment_url": settings.cg_payment_url,
            "pricing_tiers": list_pricing_tiers(),
        }

    def check_and_consume(
        self,
        access: AccessContext,
        metric: Literal["scan", "chat"],
    ) -> Tuple[bool, Optional[Dict[str, Any]]]:
        """Atomically check daily quota for `scan` or `chat` and increment usage if allowed."""
        if not is_subscription_enforced():
            return True, None

        limit = access.spec.daily_scans if metric == "scan" else access.spec.daily_chat
        day = _utc_day()
        exceeded_current: Optional[int] = None

        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT count FROM subscription_usage WHERE day_utc = ? AND subject_hash = ? AND metric = ?",
                (day, access.subject_hash, metric),
            ).fetchone()
            current = int(row["count"]) if row else 0

            if limit >= 0 and current >= limit:
                exceeded_current = current
            else:
                conn.execute(
                    """
                    INSERT INTO subscription_usage (day_utc, subject_hash, metric, count, updated_at)
                    VALUES (?, ?, ?, 1, ?)
                    ON CONFLICT(day_utc, subject_hash, metric) DO UPDATE SET
                        count = count + 1,
                        updated_at = excluded.updated_at
                    """,
                    (day, access.subject_hash, metric, _utc_now_iso()),
                )

        if exceeded_current is not None:
            next_tier = PlanTier.PRO if access.tier == PlanTier.FREE else PlanTier.TEAM
            if metric == "scan":
                msg = (
                    f"Дневной лимит тарифа {access.spec.name} исчерпан ({exceeded_current}/{limit} сканов в сутки). "
                    f"Демо-аудит остаётся безлимитным — перейди на {PLAN_SPECS[next_tier].name} "
                    f"({PLAN_SPECS[next_tier].price_display}) для снятия ограничений."
                )
            else:
                msg = (
                    f"Дневной лимит AI-чата на тарифе {access.spec.name} исчерпан ({exceeded_current}/{limit} сообщений в сутки). "
                    f"Перейди на {PLAN_SPECS[next_tier].name} ({PLAN_SPECS[next_tier].price_display}) для продолжения."
                )
            return False, self.build_upgrade_payload(access, f"quota:{metric}", next_tier, msg)

        return True, None

    def require_feature(
        self,
        access: AccessContext,
        feature: str,
    ) -> Tuple[bool, Optional[Dict[str, Any]]]:
        """Verify that the active subscription plan unlocks a paid feature gate."""
        if not is_subscription_enforced():
            return True, None

        spec = access.spec
        if feature == "auto_fix_pr":
            if spec.auto_fix_pr:
                return True, None
            return False, self.build_upgrade_payload(
                access,
                feature,
                PlanTier.PRO,
                (
                    "Автоматический коммит и создание GitHub PR доступны на тарифах Pro и выше "
                    "(на Free доступен предпросмотр патчей без коммита)."
                ),
            )

        if feature == "pdf_export":
            if spec.pdf_export:
                return True, None
            return False, self.build_upgrade_payload(
                access,
                feature,
                PlanTier.PRO,
                (
                    "Скачивание Compliance PDF-отчёта для реальных репозиториев доступно на тарифах Pro и выше "
                    "(Markdown .md и Демо-PDF всегда бесплатны)."
                ),
            )

        if feature == "air_gap_license":
            if spec.air_gap_license:
                return True, None
            return False, self.build_upgrade_payload(
                access,
                feature,
                PlanTier.TEAM,
                "Air-Gap On-Premise Docker лицензия доступна на тарифах Team и Enterprise.",
            )

        if feature.startswith("compliance:"):
            profile = feature.split(":", 1)[1].strip().lower().replace("_", "-")
            if profile in spec.compliance_packs:
                return True, None
            return False, self.build_upgrade_payload(
                access,
                feature,
                PlanTier.PRO,
                (
                    f"Комплаенс-пак `{profile.upper()}` доступен на тарифах Pro и выше "
                    "(профиль `GDPR` и все 14 сканеров бесплатны)."
                ),
            )

        return True, None

    def get_status_payload(self, access: AccessContext) -> Dict[str, Any]:
        return {
            "enforced": is_subscription_enforced(),
            "tier": access.tier.value,
            "plan": access.spec.to_dict(),
            "source": access.source,
            "license": access.license.to_public_dict() if access.license else None,
            "license_error": access.license_error,
            "usage": self.get_usage_snapshot(access),
            "payment_url": settings.cg_payment_url,
            "pricing_tiers": list_pricing_tiers(),
        }


_DEFAULT_STORE: Optional[SubscriptionStore] = None
_STORE_LOCK = threading.Lock()


def get_subscription_store(db_path: Optional[Path] = None) -> SubscriptionStore:
    """Return process-wide singleton SubscriptionStore backed by `settings.metrics_db_path`."""
    global _DEFAULT_STORE
    target = Path(db_path) if db_path is not None else Path(settings.metrics_db_path)
    with _STORE_LOCK:
        if _DEFAULT_STORE is None or _DEFAULT_STORE.db_path != target:
            _DEFAULT_STORE = SubscriptionStore(target)
        return _DEFAULT_STORE
