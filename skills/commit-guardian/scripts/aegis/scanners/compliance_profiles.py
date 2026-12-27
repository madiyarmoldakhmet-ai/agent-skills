"""
Modular global compliance & regulatory risk profiles for Commit Guardian.

Supports:
  - ``gdpr``    — EU General Data Protection Regulation (Art. 32 / Art. 83)
  - ``pci-dss`` — Payment Card Industry Data Security Standard v4.0
  - ``soc2``    — AICPA SOC 2 Type II Trust Services Criteria (CC6 / CC7)
  - ``kz-coap`` — Republic of Kazakhstan Art. 79 CoAP RK (tenge risk & 12-digit IIN)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

from aegis.scanners.models import ScannerType, Severity, VulnerabilityFinding
from aegis.scanners.risk_model import assess_risk, format_kzt

SUPPORTED_PROFILES = ("gdpr", "pci-dss", "soc2", "kz-coap")

_PII_CWES = {"CWE-532", "CWE-359", "CWE-312", "CWE-200", "CWE-201", "CWE-319"}
_INJECTION_CWES = {"CWE-89", "CWE-78", "CWE-88", "CWE-94", "CWE-95", "CWE-22", "CWE-502", "CWE-918", "CWE-79"}
_AUTH_CWES = {"CWE-284", "CWE-285", "CWE-287", "CWE-306", "CWE-639", "CWE-862", "CWE-863", "CWE-915", "CWE-362"}
_SECRET_CWES = {"CWE-798", "CWE-540", "CWE-321", "CWE-259"}
_CRYPTO_TLS_CWES = {"CWE-295", "CWE-297", "CWE-327", "CWE-328", "CWE-319", "CWE-614"}
_SUPPLY_CHAIN_CWES = {"CWE-506", "CWE-912", "CWE-1104"}


@dataclass
class ComplianceControlHit:
    control_id: str
    control_title: str
    severity: str
    finding_count: int
    sample_locations: List[str] = field(default_factory=list)


@dataclass
class ComplianceReport:
    profile: str
    standard_name: str
    passed: bool
    impacted_findings: int
    headline: str
    controls: List[ComplianceControlHit] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    kz_risk_kzt: Optional[int] = None

    def to_dict(self) -> Dict[str, object]:
        return {
            "profile": self.profile,
            "standard_name": self.standard_name,
            "passed": self.passed,
            "impacted_findings": self.impacted_findings,
            "headline": self.headline,
            "kz_risk_kzt": self.kz_risk_kzt,
            "controls": [
                {
                    "control_id": c.control_id,
                    "control_title": c.control_title,
                    "severity": c.severity,
                    "finding_count": c.finding_count,
                    "sample_locations": c.sample_locations,
                }
                for c in self.controls
            ],
            "notes": self.notes,
        }


def _finding_cwes(f: VulnerabilityFinding) -> Set[str]:
    return {c.strip().upper() for c in (f.cwe or []) if c}


def _match_controls(
    findings: List[VulnerabilityFinding],
    control_specs: List[tuple[str, str, Set[str], Set[ScannerType]]],
) -> tuple[List[ComplianceControlHit], int]:
    sev_order = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3, Severity.INFO: 4}
    hits: List[ComplianceControlHit] = []
    impacted_ids: Set[int] = set()

    for ctrl_id, ctrl_title, cwes, scanners in control_specs:
        matched: List[VulnerabilityFinding] = []
        for idx, f in enumerate(findings):
            if f.severity in (Severity.LOW, Severity.INFO):
                continue
            if (_finding_cwes(f) & cwes) or (f.scanner in scanners):
                matched.append(f)
                impacted_ids.add(idx)
        if matched:
            matched.sort(key=lambda item: sev_order.get(item.severity, 9))
            worst = matched[0].severity.value
            locs = [f"{m.file_path}:{m.line_start or 1}" for m in matched[:5]]
            hits.append(
                ComplianceControlHit(
                    control_id=ctrl_id,
                    control_title=ctrl_title,
                    severity=worst,
                    finding_count=len(matched),
                    sample_locations=locs,
                )
            )
    return hits, len(impacted_ids)


def evaluate_compliance(
    findings: List[VulnerabilityFinding],
    profile: str = "gdpr",
) -> ComplianceReport:
    """Map SAST/AppSec findings to a global or regional compliance standard."""
    norm = (profile or "gdpr").strip().lower().replace("_", "-")
    if norm not in SUPPORTED_PROFILES:
        raise ValueError(f"Unsupported compliance profile '{profile}'. Choose one of: {', '.join(SUPPORTED_PROFILES)}")

    if norm == "kz-coap":
        risk = assess_risk(findings)
        specs = [
            ("CoAP-79-PII", "Personal data / 12-digit KZ IIN protection (Art. 79 CoAP RK)", _PII_CWES, set()),
            ("CoAP-79-ACCESS", "Unauthorized access / injection into personal data stores", _INJECTION_CWES | _AUTH_CWES, {ScannerType.AI_LOGIC}),
            ("CoAP-79-CREDS", "Credential & key hygiene (HEAD + git history)", _SECRET_CWES, {ScannerType.SECRET, ScannerType.GIT_HISTORY}),
            ("CoAP-79-TLS", "Encrypted data transit (TLS verification)", _CRYPTO_TLS_CWES, set()),
        ]
        controls, impacted = _match_controls(findings, specs)
        passed = impacted == 0
        headline = (
            "KZ CoAP Art. 79 check passed (0 impacted findings)."
            if passed
            else f"Potential Art. 79 CoAP RK exposure: up to {format_kzt(risk.total_kzt)} ({impacted} findings)."
        )
        return ComplianceReport(
            profile="kz-coap",
            standard_name="Republic of Kazakhstan — Art. 79 CoAP RK (Personal Data Protection)",
            passed=passed,
            impacted_findings=impacted,
            headline=headline,
            controls=controls,
            notes=risk.assumptions,
            kz_risk_kzt=risk.total_kzt,
        )

    if norm == "gdpr":
        specs = [
            ("GDPR-Art.32(1)(a)", "Encryption & protection of personal data in transit and at rest", _PII_CWES | _CRYPTO_TLS_CWES, set()),
            ("GDPR-Art.32(1)(b)", "Confidentiality & integrity — prevent injection/IDOR data exposure", _INJECTION_CWES | _AUTH_CWES, {ScannerType.AI_LOGIC}),
            ("GDPR-Art.32(1)(d)", "Secret management & credential rotation (HEAD + Git Time Machine)", _SECRET_CWES, {ScannerType.SECRET, ScannerType.GIT_HISTORY}),
            ("GDPR-Art.25", "Data protection by design — prevent supply-chain & covert exfiltration", _SUPPLY_CHAIN_CWES, {ScannerType.BACKDOOR}),
        ]
        controls, impacted = _match_controls(findings, specs)
        passed = impacted == 0
        has_crit_high = any(c.severity in ("CRITICAL", "HIGH") for c in controls)
        headline = (
            "GDPR Art. 32 technical baseline passed (0 severe gaps)."
            if passed
            else (
                f"GDPR Art. 32 technical gaps detected ({impacted} findings across {len(controls)} controls; "
                f"{'high-severity data breach exposure under Art. 83' if has_crit_high else 'medium-severity hardening required'})."
            )
        )
        return ComplianceReport(
            profile="gdpr",
            standard_name="EU GDPR — Art. 25 & Art. 32 Technical Security Controls",
            passed=passed,
            impacted_findings=impacted,
            headline=headline,
            controls=controls,
            notes=[
                "Maps verified CWEs and secret/taint findings to GDPR Art. 25 (Privacy by Design) and Art. 32 (Security of Processing).",
                "Informational engineering assessment — not formal legal counsel.",
            ],
        )

    if norm == "pci-dss":
        specs = [
            ("PCI-DSS-Req.3", "Protect stored account & cardholder data / avoid hardcoded keys", _PII_CWES | _SECRET_CWES, {ScannerType.SECRET, ScannerType.GIT_HISTORY}),
            ("PCI-DSS-Req.4", "Protect cardholder data with strong cryptography during transmission", _CRYPTO_TLS_CWES, set()),
            ("PCI-DSS-Req.6.2", "Bespoke & custom software developed securely (prevent SQLi/XSS/RCE/backdoors)", _INJECTION_CWES | _SUPPLY_CHAIN_CWES, {ScannerType.BACKDOOR, ScannerType.SCA, ScannerType.PIP_AUDIT}),
            ("PCI-DSS-Req.7", "Restrict access to system components & cardholder data (IDOR/RBAC/TOCTOU)", _AUTH_CWES, {ScannerType.AI_LOGIC}),
        ]
        controls, impacted = _match_controls(findings, specs)
        passed = impacted == 0
        headline = (
            "PCI-DSS v4.0 code-level check passed (0 impacted findings)."
            if passed
            else f"PCI-DSS v4.0 code-level gaps: {impacted} findings across {len(controls)} requirements."
        )
        return ComplianceReport(
            profile="pci-dss",
            standard_name="PCI-DSS v4.0 — Secure Software & Access Control Requirements",
            passed=passed,
            impacted_findings=impacted,
            headline=headline,
            controls=controls,
            notes=[
                "Covers PCI-DSS v4.0 Req. 3, 4, 6.2/6.3 (custom code & vulnerable components), and Req. 7 (least privilege).",
                "Automated pre-audit check; does not replace a QSA Report on Compliance.",
            ],
        )

    # soc2
    specs = [
        ("SOC2-CC6.1", "Logical access security — authentication, authorization, and secret protection", _AUTH_CWES | _SECRET_CWES, {ScannerType.SECRET, ScannerType.GIT_HISTORY, ScannerType.AI_LOGIC}),
        ("SOC2-CC6.6", "Boundary protection — prevent injection, SSRF, and insecure transport", _INJECTION_CWES | _CRYPTO_TLS_CWES, set()),
        ("SOC2-CC6.8", "Prevent and detect unauthorized or malicious software (backdoors/supply chain)", _SUPPLY_CHAIN_CWES, {ScannerType.BACKDOOR, ScannerType.SCA, ScannerType.PIP_AUDIT}),
        ("SOC2-CC7.1", "Configuration & architectural hardening (headers, rate limiting, debug mode)", _PII_CWES, {ScannerType.SYSTEM_ANALYST}),
    ]
    controls, impacted = _match_controls(findings, specs)
    passed = impacted == 0
    headline = (
        "SOC 2 Type II CC6/CC7 technical check passed (0 impacted findings)."
        if passed
        else f"SOC 2 CC6/CC7 technical gaps: {impacted} findings across {len(controls)} Trust Services Criteria."
    )
    return ComplianceReport(
        profile="soc2",
        standard_name="AICPA SOC 2 Type II — Trust Services Criteria (CC6 & CC7)",
        passed=passed,
        impacted_findings=impacted,
        headline=headline,
        controls=controls,
        notes=[
            "Maps code and architecture findings to SOC 2 Common Criteria CC6.1, CC6.6, CC6.8, and CC7.1.",
            "Designed for continuous CI evidence collection ahead of SOC 2 audits.",
        ],
    )
