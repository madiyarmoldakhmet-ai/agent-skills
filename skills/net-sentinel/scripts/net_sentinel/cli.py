import argparse
import json

from net_sentinel.entropy import analyze_entropy
from net_sentinel.headers import audit_url
from net_sentinel.scanner import parse_ports, scan_ports


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="net-sentinel",
        description="Zero-dependency TCP scanner, HTTP security header auditor, and entropy analyzer.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Scan TCP ports on a host.")
    scan_p.add_argument("host", help="Target hostname or IP address.")
    scan_p.add_argument("--ports", default="22,80,443,8000,8080", help="Port list/ranges.")
    scan_p.add_argument("--timeout", type=float, default=0.4, help="Connect timeout in seconds.")
    scan_p.add_argument("--json", action="store_true", help="Output JSON.")

    hdr_p = sub.add_parser("headers", help="Audit HTTP response security headers.")
    hdr_p.add_argument("url", help="Target HTTP/HTTPS URL.")
    hdr_p.add_argument("--timeout", type=float, default=4.0, help="Request timeout in seconds.")
    hdr_p.add_argument("--json", action="store_true", help="Output JSON.")

    ent_p = sub.add_parser("entropy", help="Evaluate password/secret entropy bits.")
    ent_p.add_argument("secret", help="Secret string to measure.")
    ent_p.add_argument("--json", action="store_true", help="Output JSON.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "scan":
        ports = parse_ports(args.ports)
        results = scan_ports(args.host, ports, timeout=args.timeout)
        if args.json:
            print(json.dumps([r.__dict__ for r in results], indent=2))
            return 0
        for r in results:
            state = "OPEN" if r.is_open else "closed"
            print(f"{r.port:>5}/tcp  {state:<6}  ({r.service})")
        return 0

    if args.command == "headers":
        res = audit_url(args.url, timeout=args.timeout)
        if args.json:
            print(json.dumps(res.__dict__, indent=2))
            return 0
        print(f"URL: {res.url} (HTTP {res.status_code}) | Score: {res.score}/100")
        print(f"Present: {', '.join(sorted(res.present)) or 'none'}")
        print(f"Missing: {', '.join(res.missing) or 'none'}")
        return 0

    if args.command == "entropy":
        rep = analyze_entropy(args.secret)
        if args.json:
            print(json.dumps(rep.__dict__, indent=2))
            return 0
        print(
            f"Length: {rep.length} | Pool: {rep.pool_size} | "
            f"Entropy: {rep.entropy_bits} bits | Rating: {rep.rating}"
        )
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
