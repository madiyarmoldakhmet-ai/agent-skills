"""
Commit Guardian — Zero-Dependency Model Context Protocol (MCP) Server (stdio JSON-RPC 2.0).

Connects deterministic 14-engine AppSec scanning, Git Time Machine (deleted secret recovery),
Proof-Carrying Self-Heal (AST patch -> syntax check -> SAST re-scan -> rollback), STRIDE
architecture analysis, and modular compliance packs directly into:
  - Claude Code:   `claude mcp add commit-guardian -- commit-guardian mcp`
  - Cursor / Codex / Windsurf / Antigravity / VS Code MCP clients

100% local-first: zero external cloud egress unless explicitly opted in.
All diagnostic logs are routed strictly to stderr so stdout remains clean JSON-RPC 2.0.
"""

from __future__ import annotations

import asyncio
import json
import logging
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from aegis.scanners.compliance_profiles import SUPPORTED_PROFILES, evaluate_compliance
from aegis.scanners.models import Severity, VulnerabilityFinding
from aegis.scanners.sast_scanner import SASTScanner
from aegis.scanners.security_score import calculate_score, get_grade

logger = logging.getLogger("aegis.mcp_server")

SERVER_NAME = "commit-guardian"
SERVER_VERSION = "2.1.0"
PROTOCOL_VERSION = "2024-11-05"

TOOLS: List[Dict[str, Any]] = [
    {
        "name": "scan_repository",
        "description": (
            "Run Commit Guardian's deterministic 14-engine AppSec audit on a local repository or directory "
            "(Python/JS/TS/Next.js/Flutter/Dart AST, cross-file Taint, Secrets, Backdoors/Trojan Source, "
            "IDOR/TOCTOU business logic, SCA/OSV CVEs, Git Time Machine, and STRIDE architecture). "
            "100% local, zero cloud egress by default."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Path to the local repository or directory to scan (defaults to '.').",
                    "default": ".",
                },
                "compliance": {
                    "type": "string",
                    "enum": list(SUPPORTED_PROFILES),
                    "description": "Optional compliance framework mapping: gdpr, pci-dss, soc2, or kz-coap.",
                },
                "max_findings": {
                    "type": "integer",
                    "description": "Maximum number of findings returned in the tool response (default 50).",
                    "default": 50,
                    "minimum": 1,
                    "maximum": 200,
                },
                "include_ai_filter": {
                    "type": "boolean",
                    "description": "Run local LLM false-positive filter if Ollama/LLM is available (default false for instant deterministic MCP replies).",
                    "default": False,
                },
            },
            "required": ["path"],
        },
    },
    {
        "name": "scan_git_history",
        "description": (
            "Git Time Machine: replay git commit history to discover deleted 'ghost' secrets (API keys, "
            "tokens, private keys) removed from HEAD but still recoverable in past commits."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Path to the local git repository (defaults to '.').",
                    "default": ".",
                },
                "max_commits": {
                    "type": "integer",
                    "description": "Maximum recent commits to inspect (default 200).",
                    "default": 200,
                    "minimum": 1,
                    "maximum": 2000,
                },
            },
            "required": ["path"],
        },
    },
    {
        "name": "heal_and_verify",
        "description": (
            "Proof-Carrying Self-Heal: applies deterministic security fixes in an isolated sandbox copy, "
            "validates syntax (ast.parse / JS validator), re-scans with SAST, automatically rolls back "
            "any patch that introduces a regression, and returns verified unified diffs + before/after score."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Path to the local repository or directory to heal.",
                    "default": ".",
                },
                "apply": {
                    "type": "boolean",
                    "description": "Write verified patches back to disk (default false = safe dry-run diff).",
                    "default": False,
                },
                "run_tests": {
                    "type": "boolean",
                    "description": "Run pytest in the sandbox before accepting patches (default false for fast MCP turnaround).",
                    "default": False,
                },
            },
            "required": ["path"],
        },
    },
    {
        "name": "audit_architecture",
        "description": (
            "Run Commit Guardian's System Architecture Analyst & STRIDE Threat Modeler: discovers tech stack, "
            "API routes, authentication coverage %, datastores, trust-boundary misconfigurations, and conceptual "
            "cross-file risk chains."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Path to the local repository to analyze.",
                    "default": ".",
                }
            },
            "required": ["path"],
        },
    },
    {
        "name": "check_compliance",
        "description": (
            "Evaluate a local repository against a regulatory compliance pack (gdpr, pci-dss, soc2, or kz-coap) "
            "and return impacted controls, severity breakdown, and remediation locations."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Path to the local repository to evaluate.",
                    "default": ".",
                },
                "profile": {
                    "type": "string",
                    "enum": list(SUPPORTED_PROFILES),
                    "description": "Compliance standard: gdpr, pci-dss, soc2, or kz-coap.",
                    "default": "gdpr",
                },
            },
            "required": ["path", "profile"],
        },
    },
    {
        "name": "export_sarif_report",
        "description": (
            "Scan a local repository and write a GitHub Code Scanning compatible SARIF 2.1.0 JSON report."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Path to the local repository to scan.",
                    "default": ".",
                },
                "output_path": {
                    "type": "string",
                    "description": "Destination file path for SARIF output (default '<path>/commit-guardian.sarif').",
                },
            },
            "required": ["path"],
        },
    },
]


def _resolve_target_path(raw_path: str) -> Path:
    target = Path(raw_path or ".").expanduser().resolve()
    if not target.exists():
        raise FileNotFoundError(f"Target path does not exist: {target}")
    return target


def _serialize_finding(f: VulnerabilityFinding) -> Dict[str, Any]:
    return {
        "id": f.id,
        "severity": f.severity.value,
        "scanner": f.scanner.value,
        "title": f.title,
        "file_path": f.file_path,
        "line_start": f.line_start,
        "line_end": f.line_end,
        "cwe": f.cwe,
        "cve": f.cve,
        "description": f.description,
        "recommendation": f.recommendation,
        "code_snippet": (f.code_snippet or "")[:360],
    }


def _build_sarif_dict(findings: List[VulnerabilityFinding]) -> Dict[str, Any]:
    results = []
    for f in findings:
        level = "error" if f.severity in (Severity.CRITICAL, Severity.HIGH) else "note" if f.severity == Severity.INFO else "warning"
        results.append(
            {
                "ruleId": f.cwe[0] if f.cwe else f.id,
                "level": level,
                "message": {"text": f"{f.title}: {f.description}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(f.file_path)},
                            "region": {"startLine": f.line_start or 1},
                        }
                    }
                ],
            }
        )
    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Commit Guardian",
                        "version": SERVER_VERSION,
                        "informationUri": "https://github.com/madiyarmoldakhmet-ai/cybersecyritybot",
                    }
                },
                "results": results,
            }
        ],
    }


async def execute_mcp_tool(name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
    """Execute one Commit Guardian MCP tool and return a structured JSON-serializable dict."""
    args = arguments or {}

    if name == "scan_repository":
        target = _resolve_target_path(str(args.get("path", ".")))
        max_findings = max(1, min(int(args.get("max_findings", 50)), 200))
        include_ai = bool(args.get("include_ai_filter", False))
        scanner = SASTScanner(enable_ai_logic_llm=include_ai, enable_ai_filter=include_ai)
        res = await scanner.scan(target)
        score = calculate_score(res.findings)
        grade, _, recommendation = get_grade(score)
        sev_counts = {sev.value: cnt for sev, cnt in res.findings_by_severity.items()}

        payload: Dict[str, Any] = {
            "target": str(target),
            "duration_seconds": res.duration_seconds,
            "security_score": score,
            "grade": grade,
            "recommendation": recommendation,
            "total_findings": res.total_findings,
            "findings_by_severity": sev_counts,
            "findings": [_serialize_finding(f) for f in res.findings[:max_findings]],
            "truncated": res.total_findings > max_findings,
        }
        compliance_profile = args.get("compliance")
        if compliance_profile:
            payload["compliance"] = evaluate_compliance(res.findings, str(compliance_profile)).to_dict()
        return payload

    if name == "scan_git_history":
        from aegis.scanners.git_history import GitHistoryScanner

        target = _resolve_target_path(str(args.get("path", ".")))
        max_commits = max(1, min(int(args.get("max_commits", 200)), 2000))
        if not GitHistoryScanner.is_git_repo(target):
            return {
                "target": str(target),
                "is_git_repo": False,
                "ghost_secrets_found": 0,
                "findings": [],
                "message": "Target directory is not a git repository.",
            }
        hist_scanner = GitHistoryScanner(max_commits=max_commits)
        hist_result = await asyncio.to_thread(hist_scanner.scan_history, target)
        findings = GitHistoryScanner.to_findings(hist_result)
        return {
            "target": str(target),
            "is_git_repo": True,
            "commits_scanned": hist_result.commits_scanned,
            "ghost_secrets_found": len(findings),
            "findings": [_serialize_finding(f) for f in findings],
        }

    if name == "heal_and_verify":
        from aegis.core.self_heal import SelfHealer

        target = _resolve_target_path(str(args.get("path", ".")))
        apply_changes = bool(args.get("apply", False))
        run_tests = bool(args.get("run_tests", False))
        healer = SelfHealer(run_tests=run_tests, enable_llm_fallback=False)
        report = await healer.heal(target, apply_to=target if apply_changes else None)
        return {
            "target": str(target),
            "applied_to_disk": apply_changes and (report.tests_passed is not False),
            "before_score": report.before_score,
            "before_grade": report.before_grade,
            "after_score": report.after_score,
            "after_grade": report.after_grade,
            "before_findings": report.before_findings,
            "after_findings": report.after_findings,
            "fixed_count": report.fixed_count,
            "reverted_files": report.reverted_files,
            "tests_passed": report.tests_passed,
            "fixes": [
                {
                    "file_path": fx.file_path,
                    "fixers": fx.fixers,
                    "fixed_findings": fx.fixed_findings,
                    "verified": fx.verified,
                    "diff": fx.diff,
                }
                for fx in report.fixes
            ],
            "manual_actions": [m.model_dump() for m in report.manual_actions[:20]],
        }

    if name == "audit_architecture":
        from aegis.scanners.system_analyst import SystemAnalystScanner

        target = _resolve_target_path(str(args.get("path", ".")))
        scanner = SASTScanner(enable_ai_logic_llm=False, enable_ai_filter=False)
        res = await scanner.scan(target)
        sa = res.system_analysis
        if not sa:
            analyst = SystemAnalystScanner()
            sys_findings, raw_sa = await analyst.scan(target)
            sa = analyst.enrich_with_findings(raw_sa, res.findings + sys_findings)
        return {
            "target": str(target),
            "total_findings": res.total_findings,
            "system_analysis": sa,
        }

    if name == "check_compliance":
        target = _resolve_target_path(str(args.get("path", ".")))
        profile = str(args.get("profile", "gdpr"))
        scanner = SASTScanner(enable_ai_logic_llm=False, enable_ai_filter=False)
        res = await scanner.scan(target)
        comp = evaluate_compliance(res.findings, profile)
        return {
            "target": str(target),
            "duration_seconds": res.duration_seconds,
            "total_findings": res.total_findings,
            **comp.to_dict(),
        }

    if name == "export_sarif_report":
        target = _resolve_target_path(str(args.get("path", ".")))
        out_raw = args.get("output_path")
        out_path = Path(out_raw).expanduser().resolve() if out_raw else (target / "commit-guardian.sarif")
        scanner = SASTScanner(enable_ai_logic_llm=False, enable_ai_filter=False)
        res = await scanner.scan(target)
        sarif = _build_sarif_dict(res.findings)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(sarif, indent=2), encoding="utf-8")
        return {
            "target": str(target),
            "output_path": str(out_path),
            "results_count": len(sarif["runs"][0]["results"]),
            "duration_seconds": res.duration_seconds,
        }

    raise ValueError(f"Unknown MCP tool: {name}")


async def handle_jsonrpc_message(msg: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Process one JSON-RPC 2.0 MCP message and return a response dict (or None for notifications)."""
    method = msg.get("method")
    msg_id = msg.get("id")
    params = msg.get("params") or {}

    # Notifications have no id and expect no reply
    if msg_id is None:
        return None

    if method == "initialize":
        client_version = params.get("protocolVersion") or PROTOCOL_VERSION
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": client_version,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                "instructions": (
                    "Commit Guardian runs 14 deterministic local AppSec scanners, Git Time Machine "
                    "deleted-secret recovery, and Proof-Carrying Self-Heal patches without sending source code to the cloud."
                ),
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS}}

    if method == "tools/call":
        tool_name = params.get("name", "")
        tool_args = params.get("arguments") or {}
        try:
            result = await execute_mcp_tool(tool_name, tool_args)
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False, indent=2)}],
                    "isError": False,
                },
            }
        except Exception as exc:
            logger.exception(f"MCP tool '{tool_name}' failed: {exc}")
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps({"error": str(exc)}, ensure_ascii=False)}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def _read_framed_message(stream) -> Optional[tuple[Dict[str, Any], bool]]:
    """
    Read either newline-delimited JSON-RPC (standard MCP stdio) or Content-Length framed JSON-RPC.
    Returns `(parsed_dict, use_content_length_framing)` or `None` on EOF.
    """
    while True:
        raw_line = stream.readline()
        if not raw_line:
            return None
        line_str = raw_line.decode("utf-8", errors="replace").strip()
        if not line_str:
            continue

        # LSP / Content-Length framing support
        if line_str.lower().startswith("content-length:"):
            length = int(line_str.split(":", 1)[1].strip())
            while True:
                hdr = stream.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = stream.read(length)
            if not body:
                return None
            return json.loads(body.decode("utf-8")), True

        # Standard newline-delimited JSON-RPC 2.0 (MCP spec)
        return json.loads(line_str), False


def _write_framed_message(stream, payload: Dict[str, Any], use_content_length: bool) -> None:
    encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if use_content_length:
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stream.write(header + encoded)
    else:
        stream.write(encoded + b"\n")
    stream.flush()


async def serve_stdio() -> None:
    """Run the Commit Guardian MCP server over stdin/stdout (blocking until EOF)."""
    # Force all logging to stderr so stdout stays strictly JSON-RPC 2.0
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING, force=True)
    in_stream = sys.stdin.buffer
    out_stream = sys.stdout.buffer

    while True:
        item = await asyncio.to_thread(_read_framed_message, in_stream)
        if item is None:
            break
        msg, framed = item
        try:
            response = await handle_jsonrpc_message(msg)
        except Exception as exc:
            logger.exception(f"Unexpected MCP dispatch error: {exc}")
            response = (
                {
                    "jsonrpc": "2.0",
                    "id": msg.get("id"),
                    "error": {"code": -32603, "message": str(exc)},
                }
                if msg.get("id") is not None
                else None
            )
        if response is not None:
            _write_framed_message(out_stream, response, framed)


def run_mcp_stdio() -> None:
    """Synchronous entry point invoked by `commit-guardian mcp`."""
    asyncio.run(serve_stdio())


if __name__ == "__main__":
    run_mcp_stdio()
