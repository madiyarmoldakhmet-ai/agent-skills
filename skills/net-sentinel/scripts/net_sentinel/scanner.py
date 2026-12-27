from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
import socket

COMMON_SERVICES: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    143: "imap",
    443: "https",
    3306: "mysql",
    5432: "postgresql",
    6379: "redis",
    8000: "http-alt",
    8080: "http-proxy",
}


@dataclass(frozen=True)
class PortResult:
    """Result for a single probed TCP port."""

    port: int
    is_open: bool
    service: str


def parse_ports(spec: str) -> list[int]:
    """Parse a comma/range port string like '22,80,8000-8003' into sorted unique ports."""
    ports: set[int] = set()
    for token in spec.split(","):
        part = token.strip()
        if not part:
            continue
        if "-" in part:
            lo_str, hi_str = part.split("-", 1)
            lo, hi = int(lo_str), int(hi_str)
            if lo < 1 or hi > 65535 or lo > hi:
                raise ValueError(f"Invalid port range: {part}")
            ports.update(range(lo, hi + 1))
        else:
            port = int(part)
            if port < 1 or port > 65535:
                raise ValueError(f"Invalid port number: {port}")
            ports.add(port)
    if not ports:
        raise ValueError("No valid ports specified")
    return sorted(ports)


def probe_port(host: str, port: int, timeout: float = 0.4) -> PortResult:
    """Attempt a TCP connect probe to host:port."""
    service = COMMON_SERVICES.get(port, "unknown")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        code = sock.connect_ex((host, port))
        return PortResult(port=port, is_open=(code == 0), service=service)


def scan_ports(
    host: str,
    ports: list[int],
    timeout: float = 0.4,
    max_workers: int = 32,
) -> list[PortResult]:
    """Concurrently probe TCP ports on host and return sorted PortResult items."""
    if not ports:
        return []
    workers = min(max_workers, len(ports))
    results: list[PortResult] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(probe_port, host, port, timeout): port for port in ports}
        for future in as_completed(futures):
            results.append(future.result())
    results.sort(key=lambda item: item.port)
    return results
